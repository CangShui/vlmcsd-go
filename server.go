package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	logToStdout      bool
	logFilePath      string
	logRetentionDays int
	logConnections   bool

	logChan    chan string
	logDone    chan struct{}
	logStarted bool
)

// setupLogger configures terminal and optional file logging. If file retention
// is enabled the log file is trimmed on startup, then a background goroutine
// drains a buffered channel so that the hot path never blocks on disk I/O or
// contends a mutex. The drain goroutine also runs periodic retention.
func setupLogger(stdout bool, filePath string, retentionDays int) {
	logToStdout = stdout
	logFilePath = filePath
	logRetentionDays = retentionDays

	if !stdout && filePath == "" {
		return
	}

	if filePath != "" && retentionDays > 0 {
		if err := trimLogFile(filePath, retentionDays); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Cannot trim log file %s: %s\n", filePath, err)
		}
	}

	logChan = make(chan string, 4096)
	logDone = make(chan struct{})
	logStarted = true
	go logDrain()
}

func closeLogger() {
	if logStarted {
		close(logDone)
	}
}

// logDrain is the single background goroutine that owns all file I/O. It reads
// formatted log lines from the channel, writes them to stdout and/or the log
// file, and periodically trims the file when retention is configured. Because
// only this goroutine touches the file handle there is no mutex contention on
// the hot path.
func logDrain() {
	var f *os.File
	var disabled bool

	if logFilePath != "" {
		if dir := filepath.Dir(logFilePath); dir != "." && dir != "" {
			os.MkdirAll(dir, 0755)
		}
		var err error
		f, err = os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Cannot open log file %s: %s. Activation service continues.\n", logFilePath, err)
			disabled = true
		}
	}

	var retentionTicker <-chan time.Time
	if logRetentionDays > 0 && logFilePath != "" {
		tk := time.NewTicker(24 * time.Hour)
		defer tk.Stop()
		retentionTicker = tk.C
	}

	for {
		select {
		case line := <-logChan:
			if logToStdout {
				fmt.Print(line)
			}
			if f != nil && !disabled {
				if _, err := f.WriteString(line); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: Cannot write log file %s: %s. File logging disabled; activation service continues.\n", logFilePath, err)
					f.Close()
					f = nil
					disabled = true
				}
			}
		case <-retentionTicker:
			if f != nil {
				f.Close()
				f = nil
			}
			if err := trimLogFile(logFilePath, logRetentionDays); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Cannot trim log file %s: %s\n", logFilePath, err)
			}
			var err error
			f, err = os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Cannot reopen log file %s: %s. File logging disabled; activation service continues.\n", logFilePath, err)
				disabled = true
			} else {
				disabled = false
			}
		case <-logDone:
			if f != nil {
				f.Close()
			}
			// Drain any remaining buffered messages before exit.
			for {
				select {
				case line := <-logChan:
					if logToStdout {
						fmt.Print(line)
					}
				default:
					return
				}
			}
		}
	}
}

// trimLogFile keeps only lines whose timestamp is within retentionDays. It
// streams through the file line-by-line (instead of ReadFile into memory)
// and writes the result to a temp file, then atomically renames it.
func trimLogFile(filePath string, retentionDays int) error {
	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	tmpPath := filePath + ".tmp"
	tmp, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	cutoff := time.Now().AddDate(0, 0, -retentionDays)
	scanner := bufio.NewScanner(f)
	writer := bufio.NewWriter(tmp)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		t, ok := parseLogLineTime(line)
		if ok && t.Before(cutoff) {
			continue
		}
		writer.Write(line)
		writer.WriteByte('\n')
	}
	writer.Flush()
	tmp.Close()

	if err := scanner.Err(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	return os.Rename(tmpPath, filePath)
}

func parseLogLineTime(line []byte) (time.Time, bool) {
	if len(line) < len("[2006-01-02 15:04:05]") || line[0] != '[' {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", string(line[1:20]), time.Local)
	return t, err == nil
}

// logger formats a timestamped line and sends it to the drain goroutine.
// The channel send provides natural back-pressure: if the drain goroutine is
// blocked on slow disk I/O, callers will briefly wait rather than grow memory
// unboundedly.
func logger(format string, args ...interface{}) {
	if !logStarted {
		return
	}
	msg := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
	line := fmt.Sprintf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
	logChan <- line
}

// recvExact reads exactly len(buf) bytes or returns false on EOF/error.
func recvExact(conn net.Conn, buf []byte) bool {
	_, err := io.ReadFull(conn, buf)
	return err == nil
}

func sendAll(conn net.Conn, data []byte) bool {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return false
		}
		data = data[n:]
	}
	return true
}

// serveClient handles one TCP connection.
func serveClient(conn net.Conn, rpcAssocGroup uint32, d *kmsData) {
	defer conn.Close()

	ipstr := conn.RemoteAddr().String()
	// Strip "::ffff:" IPv4-mapped prefix to match vlmcsd's IPv4 reporting.
	if strings.HasPrefix(ipstr, "[::ffff:") {
		ipstr = ipstr[len("[::ffff:"):]
		if i := strings.LastIndex(ipstr, "]"); i >= 0 {
			ipstr = ipstr[:i] + ipstr[i+1:]
		}
	}
	network := "IPv4"
	if isIPv6(conn.RemoteAddr()) {
		network = "IPv6"
	}
	if logConnections {
		logger("%s connection accepted: %s.", network, ipstr)
	}

	rpcServer(conn, rpcAssocGroup, ipstr, d)

	if logConnections {
		logger("%s connection closed: %s.", network, ipstr)
	}
}

func isIPv6(addr net.Addr) bool {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP.To4() == nil
	}
	return strings.Contains(addr.String(), "[") || strings.Contains(addr.String(), ":")
}
