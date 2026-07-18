package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var logMutex sync.Mutex
var logToStdout bool
var logFile *os.File
var logFilePath string
var logRetentionDays int
var logConnections bool
var logFileDisabled bool

// setupLogger configures terminal and optional file logging. File retention is
// applied once during startup by dropping timestamped lines older than N days.
func setupLogger(stdout bool, filePath string, retentionDays int) {
	logMutex.Lock()
	defer logMutex.Unlock()

	logToStdout = stdout
	if filePath == "" {
		return
	}
	logFilePath = filePath
	logRetentionDays = retentionDays
	if retentionDays > 0 {
		if err := trimLogFile(filePath, retentionDays); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Cannot trim log file %s: %s\n", filePath, err)
		}
	}
	if dir := filepath.Dir(filePath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			disableFileLoggerLocked("create log directory", err)
			return
		}
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		disableFileLoggerLocked("open log file", err)
		return
	}
	logFile = f
	logFileDisabled = false
	if retentionDays > 0 {
		go logRetentionLoop()
	}
}

func closeLogger() {
	logMutex.Lock()
	defer logMutex.Unlock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
}

func logRetentionLoop() {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		enforceLogRetention()
	}
}

func enforceLogRetention() {
	logMutex.Lock()
	defer logMutex.Unlock()
	if logFilePath == "" || logRetentionDays <= 0 {
		return
	}
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	if err := trimLogFile(logFilePath, logRetentionDays); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Cannot trim log file %s: %s\n", logFilePath, err)
	}
	f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		disableFileLoggerLocked("reopen log file", err)
		return
	}
	logFile = f
	logFileDisabled = false
}

func trimLogFile(filePath string, retentionDays int) error {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cutoff := time.Now().AddDate(0, 0, -retentionDays)
	var kept [][]byte
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		t, ok := parseLogLineTime(line)
		if ok && t.Before(cutoff) {
			continue
		}
		kept = append(kept, line)
	}
	out := bytes.Join(kept, []byte{'\n'})
	if len(out) > 0 {
		out = append(out, '\n')
	}
	return os.WriteFile(filePath, out, 0644)
}

func parseLogLineTime(line []byte) (time.Time, bool) {
	if len(line) < len("[2006-01-02 15:04:05]") || line[0] != '[' {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", string(line[1:20]), time.Local)
	return t, err == nil
}

// logger writes a single human-readable log line to the terminal and optional
// file. Callers provide the message body without timestamp.
func logger(format string, args ...interface{}) {
	if !logToStdout && logFile == nil {
		return
	}
	msg := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
	line := fmt.Sprintf("[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
	logMutex.Lock()
	defer logMutex.Unlock()
	if logToStdout {
		fmt.Print(line)
	}
	if logFile != nil {
		if _, err := logFile.WriteString(line); err != nil {
			disableFileLoggerLocked("write log file", err)
		}
	}
}

func disableFileLoggerLocked(action string, err error) {
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	if !logFileDisabled {
		fmt.Fprintf(os.Stderr, "Warning: Cannot %s %s: %s. File logging disabled; activation service continues.\n", action, logFilePath, err)
	}
	logFileDisabled = true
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
