package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const versionString = "vlmcsd-go 1.0"

type listenSpec struct {
	addr string
	port string
}

type options struct {
	listen       []listenSpec
	port         string
	dataFile     string
	randomLevel  int
	lcid         int
	hostBuild    int
	ndr64        int // -1 = unset, 0 = off, 1 = on
	btfn         int // -1 = unset, 0 = off, 1 = on
	disconnect   bool
	timeout      int
	whitelisting int
	checkTime    int // -1 unset, 0 off, 1 on
	verbose      bool
	quiet        bool
	logStdout    bool
	logFile      string
	logRetention int
	showVersion  bool
	showHelp     bool
}

func defaultOptions() *options {
	return &options{
		port:         "1688",
		randomLevel:  -1,
		lcid:         -1,
		hostBuild:    -1,
		ndr64:        -1,
		btfn:         -1,
		timeout:      -1,
		whitelisting: -1,
		checkTime:    -1,
	}
}

func parseArgs(argv []string) *options {
	o := defaultOptions()
	i := 0
	for i < len(argv) {
		a := argv[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			i++
			continue
		}
		opt := a[1:]
		// Handle combined short options and value-taking options.
		consumed, ok := o.handleOpt(opt, argv, i)
		if !ok {
			// Unknown option; skip.
			i++
			continue
		}
		i += consumed
	}
	return o
}

// handleOpt processes one option token starting at argv[i]. Returns the number of
// argv slots consumed and whether the option was recognized.
func (o *options) handleOpt(opt string, argv []string, i int) (int, bool) {
	if opt == "-log-file" {
		if i+1 < len(argv) {
			o.logFile = argv[i+1]
		}
		return 2, true
	}
	if strings.HasPrefix(opt, "-log-file=") {
		o.logFile = strings.TrimPrefix(opt, "-log-file=")
		return 1, true
	}
	if opt == "-log-retention-days" {
		if i+1 < len(argv) {
			o.logRetention = atoiSafe(argv[i+1])
		}
		return 2, true
	}
	if strings.HasPrefix(opt, "-log-retention-days=") {
		o.logRetention = atoiSafe(strings.TrimPrefix(opt, "-log-retention-days="))
		return 1, true
	}

	// Options that take an argument: either as -X<val> or -X <val>.
	takesArg := func(name string) (string, bool) {
		// opt is the text after '-'. name is a single char.
		if len(opt) >= 1 && string(opt[0]) == name {
			if len(opt) > 1 {
				return opt[1:], true
			}
			if i+1 < len(argv) {
				return argv[i+1], true
			}
		}
		return "", false
	}

	switch {
	case strings.HasPrefix(opt, "L"):
		v, ok := takesArg("L")
		if !ok {
			return 2, true
		}
		o.listen = append(o.listen, parseListen(v))
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "P"):
		v, ok := takesArg("P")
		if !ok {
			return 2, true
		}
		o.port = v
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "j"):
		v, ok := takesArg("j")
		if !ok {
			return 2, true
		}
		o.dataFile = v
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "r"):
		v, ok := takesArg("r")
		if !ok {
			return 2, true
		}
		o.randomLevel = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "C"):
		v, ok := takesArg("C")
		if !ok {
			return 2, true
		}
		o.lcid = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "H"):
		v, ok := takesArg("H")
		if !ok {
			return 2, true
		}
		o.hostBuild = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "N"):
		v, ok := takesArg("N")
		if !ok {
			return 2, true
		}
		o.ndr64 = atoiBool(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "B"):
		v, ok := takesArg("B")
		if !ok {
			return 2, true
		}
		o.btfn = atoiBool(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "t"):
		v, ok := takesArg("t")
		if !ok {
			return 2, true
		}
		o.timeout = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "K"):
		v, ok := takesArg("K")
		if !ok {
			return 2, true
		}
		o.whitelisting = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "c"):
		v, ok := takesArg("c")
		if !ok {
			return 2, true
		}
		o.checkTime = atoiBool(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "A"):
		v, ok := takesArg("A")
		if !ok {
			return 2, true
		}
		// Activation interval (minutes). Accept simple integer.
		n := atoiSafe(v)
		vlActivationInterval = uint32(n)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "R"):
		v, ok := takesArg("R")
		if !ok {
			return 2, true
		}
		n := atoiSafe(v)
		vlRenewalInterval = uint32(n)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case opt == "d":
		o.disconnect = true
		return 1, true
	case opt == "k":
		o.disconnect = false
		return 1, true
	case opt == "e":
		o.logStdout = true
		return 1, true
	case strings.HasPrefix(opt, "F"):
		v, ok := takesArg("F")
		if !ok {
			return 2, true
		}
		o.logFile = v
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case strings.HasPrefix(opt, "Y"):
		v, ok := takesArg("Y")
		if !ok {
			return 2, true
		}
		o.logRetention = atoiSafe(v)
		if len(opt) == 1 {
			return 2, true
		}
		return 1, true
	case opt == "D":
		return 1, true
	case opt == "v":
		o.verbose = true
		return 1, true
	case opt == "q":
		o.quiet = true
		return 1, true
	case opt == "V":
		o.showVersion = true
		return 1, true
	case opt == "h":
		o.showHelp = true
		return 1, true
	}
	return 1, false
}

func parseListen(v string) listenSpec {
	// [host]:port or host:port or host
	if strings.HasPrefix(v, "[") {
		if idx := strings.Index(v, "]"); idx >= 0 {
			host := v[1:idx]
			rest := v[idx+1:]
			if strings.HasPrefix(rest, ":") {
				return listenSpec{addr: host, port: rest[1:]}
			}
			return listenSpec{addr: host, port: ""}
		}
	}
	if idx := strings.LastIndex(v, ":"); idx >= 0 {
		return listenSpec{addr: v[:idx], port: v[idx+1:]}
	}
	return listenSpec{addr: v, port: ""}
}

func atoiSafe(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func atoiBool(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "1", "true", "yes", "on":
		return 1
	case "0", "false", "no", "off":
		return 0
	}
	n, err := strconv.Atoi(s)
	if err == nil {
		return n
	}
	return 0
}

func printUsage() {
	fmt.Printf("Usage:\n  vlmcsd-go [options]\n\n")
	fmt.Printf("Options:\n")
	fmt.Printf("  -L <address>      Listen address (e.g. 0.0.0.0:1688). May be used multiple times.\n")
	fmt.Printf("  -P <port>         Default TCP port (default 1688).\n")
	fmt.Printf("  -j <file>         Use external KMS data file (.kmd).\n")
	fmt.Printf("  -r <0|1|2>        ePID randomization level (0=fixed, 1=at startup, 2=per request).\n")
	fmt.Printf("  -C <lcid>         LCID for random ePIDs.\n")
	fmt.Printf("  -H <build>        Host build number for random ePIDs.\n")
	fmt.Printf("  -N <0|1>          Use NDR64 transfer syntax.\n")
	fmt.Printf("  -B <0|1>          Use BTFN bind-time feature negotiation.\n")
	fmt.Printf("  -t <seconds>      Connection timeout (default 30).\n")
	fmt.Printf("  -K <0..3>         Whitelisting level.\n")
	fmt.Printf("  -c <0|1>          Check client time.\n")
	fmt.Printf("  -A <minutes>      VL activation interval (default 120).\n")
	fmt.Printf("  -R <minutes>      VL renewal interval (default 10080).\n")
	fmt.Printf("  -d                Disconnect immediately after a response.\n")
	fmt.Printf("  -e                Force terminal logging even when -q is used.\n")
	fmt.Printf("  -F, --log-file <file>\n")
	fmt.Printf("                    Append human-readable logs to <file>.\n")
	fmt.Printf("  -Y, --log-retention-days <days>\n")
	fmt.Printf("                    Delete timestamped log lines older than <days> on startup.\n")
	fmt.Printf("  -D                No-op (Windows).\n")
	fmt.Printf("  -v / -q           Verbose / quiet.\n")
	fmt.Printf("  -V                Print version.\n")
	fmt.Printf("  -h                Print this help.\n")
}
func main() {
	o := parseArgs(os.Args[1:])

	if o.showHelp {
		printUsage()
		return
	}
	if o.showVersion {
		fmt.Printf("vlmcsd %s %d-bit\n", versionString, 64)
		return
	}

	// Load KMS data.
	raw, err := loadKmsDataBytes(o.dataFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal: Cannot load KMS data: %s\n", err)
		os.Exit(1)
	}
	kmsData, err := parseKmsData(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fatal: Cannot parse KMS data: %s\n", err)
		os.Exit(1)
	}

	// Apply options to the global tunables.
	if o.randomLevel >= 0 {
		randomizationLevel = o.randomLevel
	}
	if o.lcid >= 0 {
		lcidArg = uint16(o.lcid)
	}
	if o.hostBuild >= 0 {
		hostBuildArg = uint16(o.hostBuild)
	}
	if o.ndr64 >= 0 {
		useServerRpcNDR64 = o.ndr64 == 1
		ndr64Defined = true
	} else {
		useServerRpcNDR64 = (kmsData.Flags & kmsOptionsUseNDR64) != 0
		if hostBuildArg != 0 && randomizationLevel != 0 {
			useServerRpcNDR64 = hostBuildArg > 7601
		}
	}
	if o.btfn >= 0 {
		useServerRpcBTFN = o.btfn == 1
	}
	if o.timeout >= 1 {
		serverTimeout = uint32(o.timeout)
	}
	if o.whitelisting >= 0 {
		whitelistingLevel = uint32(o.whitelisting)
	}
	if o.checkTime >= 0 {
		checkClientTime = o.checkTime == 1
	}
	disconnectImmediately = o.disconnect
	terminalLog := !o.quiet || o.logStdout
	setupLogger(terminalLog, o.logFile, o.logRetention)
	defer closeLogger()
	logConnections = o.verbose

	kmsResponseParams = make([]kmsResponseParam, kmsData.CsvlkCount)

	// Pre-generate ePIDs for randomization level 1.
	if randomizationLevel == 1 {
		kmsData.randomPidInit()
	}

	// Determine listen sockets.
	specs := o.listen
	if len(specs) == 0 {
		specs = []listenSpec{{addr: "0.0.0.0", port: o.port}, {addr: "::", port: o.port}}
	}

	var listeners []net.Listener
	for _, sp := range specs {
		host := sp.addr
		port := sp.port
		if port == "" {
			port = o.port
		}
		addr := net.JoinHostPort(host, port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			// IPv6 may fail if unavailable; fall back silently like vlmcsd.
			if isIPv6Addr(host) {
				continue
			}
			fmt.Fprintf(os.Stderr, "Fatal: Cannot bind to %s: %s\n", addr, err)
			os.Exit(1)
		}
		listeners = append(listeners, ln)
		logger("Listening on %s\n", addr)
	}
	if len(listeners) == 0 {
		fmt.Fprintf(os.Stderr, "Fatal: Could not bind to any listening socket.\n")
		os.Exit(1)
	}

	logger("vlmcsd %s started successfully\n", versionString)

	var wg sync.WaitGroup
	var rpcAssocGroup atomic.Uint32
	rpcAssocGroup.Store(rand.Uint32())
	for _, ln := range listeners {
		wg.Add(1)
		go func(ln net.Listener) {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				ag := rpcAssocGroup.Add(1) - 1
				go serveClient(conn, ag, kmsData)
			}
		}(ln)
	}
	wg.Wait()
}

func isIPv6Addr(host string) bool {
	return strings.Contains(host, ":") || host == "::"
}
