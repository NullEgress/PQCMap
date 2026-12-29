package wireguard

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// --- Pillar 1: Ergonomics & Invalid Inputs ---

func TestIsNetResetErr_Ergonomics(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil", nil, false},
		{"io.EOF", io.EOF, false},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF, false},
		{"context.DeadlineExceeded", context.DeadlineExceeded, false},
		{"generic error", fmt.Errorf("some error"), false},
		{"wrapped generic", fmt.Errorf("wrapped: %w", fmt.Errorf("base")), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNetResetErr(tt.err); got != tt.expected {
				t.Errorf("IsNetResetErr(%v) = %v; want %v", tt.err, got, tt.expected)
			}
		})
	}
}

func TestIsNetRefusedErr_Ergonomics(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil", nil, false},
		{"io.EOF", io.EOF, false},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF, false},
		{"context.DeadlineExceeded", context.DeadlineExceeded, false},
		{"generic error", fmt.Errorf("some error"), false},
		{"wrapped generic", fmt.Errorf("wrapped: %w", fmt.Errorf("base")), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNetRefusedErr(tt.err); got != tt.expected {
				t.Errorf("IsNetRefusedErr(%v) = %v; want %v", tt.err, got, tt.expected)
			}
		})
	}
}

// --- Pillar 2: Operational Edge Cases (Unix & Windows Errnos) ---

func TestIsNetResetErr_OperationalEdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"syscall.ECONNRESET", syscall.ECONNRESET, true},
		{"syscall.EPIPE", syscall.EPIPE, true},
		{"syscall.ECONNABORTED", syscall.ECONNABORTED, true},
		{"winWSAECONNABORTED", winWSAECONNABORTED, true},
		{"winWSAECONNRESET", winWSAECONNRESET, true},
		{"wrapped ECONNRESET", fmt.Errorf("wrapped: %w", syscall.ECONNRESET), true},
		{"wrapped EPIPE", fmt.Errorf("wrapped: %w", syscall.EPIPE), true},
		{"wrapped ECONNABORTED", fmt.Errorf("wrapped: %w", syscall.ECONNABORTED), true},
		{"wrapped winWSAECONNABORTED", fmt.Errorf("wrapped: %w", winWSAECONNABORTED), true},
		{"wrapped winWSAECONNRESET", fmt.Errorf("wrapped: %w", winWSAECONNRESET), true},
		{"errors.Join ECONNRESET", errors.Join(nil, syscall.ECONNRESET), true},
		{"errors.Join EPIPE", errors.Join(nil, syscall.EPIPE), true},
		{"errors.Join ECONNABORTED", errors.Join(nil, syscall.ECONNABORTED), true},
		{"errors.Join winWSAECONNABORTED", errors.Join(nil, winWSAECONNABORTED), true},
		{"errors.Join winWSAECONNRESET", errors.Join(nil, winWSAECONNRESET), true},
		{"case-insensitive 'reset by peer'", fmt.Errorf("connection reset by peer"), true},
		{"case-insensitive 'RESET BY PEER'", fmt.Errorf("connection RESET BY PEER"), true},
		{"case-insensitive 'forcibly closed'", fmt.Errorf("connection forcibly closed"), true},
		{"case-insensitive 'FORCIBLY CLOSED'", fmt.Errorf("connection FORCIBLY CLOSED"), true},
		{"case-insensitive 'aborted by the software'", fmt.Errorf("connection aborted by the software"), true},
		{"case-insensitive 'ABORTED BY THE SOFTWARE'", fmt.Errorf("connection ABORTED BY THE SOFTWARE"), true},
		{"wrapped OpError with SyscallError (Unix)", &net.OpError{
			Op:   "read",
			Net:  "tcp",
			Addr: nil,
			Err:  &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET},
		}, true},
		{"wrapped OpError with SyscallError (Windows 10053 WSAECONNABORTED)", &net.OpError{
			Op:  "read",
			Net: "tcp",
			Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10053)},
		}, true},
		{"wrapped OpError with SyscallError (Windows 10054 WSAECONNRESET)", &net.OpError{
			Op:   "read",
			Net:  "tcp",
			Addr: nil,
			Err:  &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10054)},
		}, true},
		{"errors.Join non-reset Errno before 10053", errors.Join(syscall.EINVAL, syscall.Errno(10053)), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNetResetErr(tt.err); got != tt.expected {
				t.Errorf("IsNetResetErr(%v) = %v; want %v", tt.err, got, tt.expected)
			}
		})
	}
}

func TestIsNetRefusedErr_OperationalEdgeCases(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"syscall.ECONNREFUSED", syscall.ECONNREFUSED, true},
		{"winWSAECONNREFUSED", winWSAECONNREFUSED, true},
		{"wrapped ECONNREFUSED", fmt.Errorf("wrapped: %w", syscall.ECONNREFUSED), true},
		{"wrapped winWSAECONNREFUSED", fmt.Errorf("wrapped: %w", winWSAECONNREFUSED), true},
		{"errors.Join ECONNREFUSED", errors.Join(nil, syscall.ECONNREFUSED), true},
		{"errors.Join winWSAECONNREFUSED", errors.Join(nil, winWSAECONNREFUSED), true},
		{"case-insensitive 'connection refused'", fmt.Errorf("connection refused"), true},
		{"case-insensitive 'CONNECTION REFUSED'", fmt.Errorf("CONNECTION REFUSED"), true},
		{"case-insensitive 'actively refused'", fmt.Errorf("actively refused"), true},
		{"case-insensitive 'ACTIVELY REFUSED'", fmt.Errorf("ACTIVELY REFUSED"), true},
		{"wrapped OpError with SyscallError (Unix)", &net.OpError{
			Op:   "dial",
			Net:  "tcp",
			Addr: nil,
			Err:  &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED},
		}, true},
		{"wrapped OpError with SyscallError (Windows)", &net.OpError{
			Op:   "dial",
			Net:  "tcp",
			Addr: nil,
			Err:  &os.SyscallError{Syscall: "connectex", Err: winWSAECONNREFUSED},
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNetRefusedErr(tt.err); got != tt.expected {
				t.Errorf("IsNetRefusedErr(%v) = %v; want %v", tt.err, got, tt.expected)
			}
		})
	}
}

// --- Pillar 3: Cross-Component Boundaries & Precedence ---

func TestClassifyNetErr_Precendence(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		fallback string
		expected string
	}{
		{"nil error", nil, "error", "ok"},
		{"ErrReadLimitExceeded", ErrReadLimitExceeded, "error", "wire_limit_exceeded"},
		{"ErrWriteLimitExceeded", ErrWriteLimitExceeded, "error", "wire_limit_exceeded"},
		{"wrapped ErrReadLimitExceeded", fmt.Errorf("wrapped: %w", ErrReadLimitExceeded), "error", "wire_limit_exceeded"},
		{"wrapped ErrWriteLimitExceeded", fmt.Errorf("wrapped: %w", ErrWriteLimitExceeded), "error", "wire_limit_exceeded"},
		{"context.DeadlineExceeded", context.DeadlineExceeded, "error", "timeout"},
		{"wrapped context.DeadlineExceeded", fmt.Errorf("wrapped: %w", context.DeadlineExceeded), "error", "timeout"},
		{"net.Error Timeout", &net.OpError{Op: "read", Net: "tcp", Err: context.DeadlineExceeded}, "error", "timeout"},
		{"IsNetResetErr ECONNRESET", syscall.ECONNRESET, "error", "reset"},
		{"IsNetResetErr EPIPE", syscall.EPIPE, "error", "reset"},
		{"IsNetResetErr ECONNABORTED", syscall.ECONNABORTED, "error", "reset"},
		{"IsNetResetErr winWSAECONNABORTED", winWSAECONNABORTED, "error", "reset"},
		{"IsNetResetErr winWSAECONNRESET", winWSAECONNRESET, "error", "reset"},
		{"IsNetResetErr 'reset by peer'", fmt.Errorf("reset by peer"), "error", "reset"},
		{"IsNetResetErr 'forcibly closed'", fmt.Errorf("forcibly closed"), "error", "reset"},
		{"IsNetResetErr 'aborted by the software'", fmt.Errorf("aborted by the software"), "error", "reset"},
		{"io.EOF", io.EOF, "error", "eof"},
		{"io.ErrUnexpectedEOF", io.ErrUnexpectedEOF, "error", "eof"},
		{"IsNetRefusedErr ECONNREFUSED", syscall.ECONNREFUSED, "error", "connect_error"},
		{"IsNetRefusedErr winWSAECONNREFUSED", winWSAECONNREFUSED, "error", "connect_error"},
		{"IsNetRefusedErr 'connection refused'", fmt.Errorf("connection refused"), "error", "connect_error"},
		{"IsNetRefusedErr 'actively refused'", fmt.Errorf("actively refused"), "error", "connect_error"},
		{"fallback 'connect_error'", fmt.Errorf("some error"), "connect_error", "connect_error"},
		{"fallback 'error'", fmt.Errorf("some error"), "error", "error"},
		{"case-insensitive 'timeout'", fmt.Errorf("timeout occurred"), "error", "timeout"},
		{"case-insensitive 'TIMEOUT'", fmt.Errorf("TIMEOUT occurred"), "error", "timeout"},
		{"case-insensitive 'deadline exceeded'", fmt.Errorf("deadline exceeded"), "error", "timeout"},
		{"case-insensitive 'DEADLINE EXCEEDED'", fmt.Errorf("DEADLINE EXCEEDED"), "error", "timeout"},
		{"case-insensitive 'eof'", fmt.Errorf("eof occurred"), "error", "eof"},
		{"case-insensitive 'EOF'", fmt.Errorf("EOF occurred"), "error", "eof"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassifyNetErr(tt.err, tt.fallback); got != tt.expected {
				t.Errorf("ClassifyNetErr(%v, %q) = %q; want %q", tt.err, tt.fallback, got, tt.expected)
			}
		})
	}
}

type stubTimeoutNetErr struct {
	msg     string
	timeout bool
}

func (e stubTimeoutNetErr) Error() string   { return e.msg }
func (e stubTimeoutNetErr) Timeout() bool   { return e.timeout }
func (e stubTimeoutNetErr) Temporary() bool { return false }

// --- Pillar 4: Adversarial Fail-Closed & Precedence Gate Tests ---

func TestClassifyNetErr_AdversarialFailClosed(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		fallback string
		expected string
	}{
		{"generic 'reset' word without peer/errno", fmt.Errorf("connection reset"), "error", "error"},
		{"generic 'reset' word with connect_error fallback", fmt.Errorf("state machine reset"), "connect_error", "connect_error"},
		{"generic 'refused' word without connection/actively", fmt.Errorf("server refused policy"), "error", "error"},
		{"refused overrides 'error' fallback to connect_error", syscall.Errno(10061), "error", "connect_error"},
		{"wrapped WSAECONNABORTED 10053 with error fallback", &net.OpError{
			Op:  "read",
			Net: "udp",
			Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10053)},
		}, "error", "reset"},
		{"wire limit beats reset substring", fmt.Errorf("forcibly closed: %w", ErrReadLimitExceeded), "error", "wire_limit_exceeded"},
		{"net.Error Timeout()==true beats reset substring", stubTimeoutNetErr{msg: "reset by peer", timeout: true}, "error", "timeout"},
		{"net.Error Timeout()==false falls through to fallback", stubTimeoutNetErr{msg: "opaque driver fault", timeout: false}, "error", "error"},
		{"net.Error Timeout()==false with connect_error fallback", stubTimeoutNetErr{msg: "opaque driver fault", timeout: false}, "connect_error", "connect_error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassifyNetErr(tt.err, tt.fallback); got != tt.expected {
				t.Errorf("ClassifyNetErr(%v, %q) = %q; want %q", tt.err, tt.fallback, got, tt.expected)
			}
		})
	}
}

// TestNoShadowNetErrClassifiersOutsideWireguard scans cmd/, internal/, and lab/ non-test
// Go files via go/ast, forbidding local classifyNetErr / classifySSHNetErr / classifyQUICNetErr
// declarations and forbidding raw "reset by peer", "forcibly closed", "aborted by the software",
// and "actively refused" string checks outside internal/wireguard/.
func TestNoShadowNetErrClassifiersOutsideWireguard(t *testing.T) {
	repoRoot := filepath.Clean("../..")
	wireguardDir := filepath.Clean(filepath.Join(repoRoot, "internal", "wireguard"))
	labDir := filepath.Clean(filepath.Join(repoRoot, "lab"))
	roots := []string{
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "internal"),
		labDir,
	}

	pkgs := make(map[string]struct{})
	var forbiddenFuncs []string
	var forbiddenStrings []string
	var forbiddenErrnos []string
	var forbiddenTimeouts []string
	fset := token.NewFileSet()

	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			clean := filepath.Clean(path)
			if d.IsDir() {
				if clean == wireguardDir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			astFile, perr := parser.ParseFile(fset, clean, nil, 0)
			if perr != nil {
				t.Errorf("failed to parse %s: %v", clean, perr)
				return nil
			}
			pkgs[filepath.Dir(clean)] = struct{}{}
			checkForForbiddenFuncs(fset, astFile, &forbiddenFuncs)
			checkForForbiddenStrings(fset, astFile, &forbiddenStrings)
			checkForForbiddenErrnoExprs(fset, astFile, &forbiddenErrnos)
			if cleanRoot != labDir {
				checkForForbiddenTimeoutExprs(fset, astFile, &forbiddenTimeouts)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if len(pkgs) < 10 {
		t.Fatalf("AST anti-clone gate scanned only %d non-wireguard packages across cmd/+internal/+lab/; expected >= 10", len(pkgs))
	}
	if len(forbiddenFuncs) > 0 {
		t.Errorf("forbidden shadow net-error classifier declarations outside internal/wireguard:\n%s", strings.Join(forbiddenFuncs, "\n"))
	}
	if len(forbiddenStrings) > 0 {
		t.Errorf("forbidden raw net-error substring literals outside internal/wireguard:\n%s", strings.Join(forbiddenStrings, "\n"))
	}
	if len(forbiddenErrnos) > 0 {
		t.Errorf("forbidden raw net-error errno/selector expressions outside internal/wireguard:\n%s", strings.Join(forbiddenErrnos, "\n"))
	}
	if len(forbiddenTimeouts) > 0 {
		t.Errorf("forbidden raw net.Error / .Timeout() shadow checks in cmd/+internal/ outside internal/wireguard:\n%s", strings.Join(forbiddenTimeouts, "\n"))
	}
}

func checkForForbiddenFuncs(fset *token.FileSet, file *ast.File, forbiddenFuncs *[]string) {
	isForbidden := func(name string) bool {
		switch strings.ToLower(name) {
		case "classifyneterr",
			"classifysshneterr",
			"classifyquicneterr",
			"classifytlsneterr",
			"classifystarttlsneterr",
			"isnetreseterr",
			"isnetrefusederr",
			"hastimeoutneterr":
			return true
		default:
			return false
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if x.Name != nil && isForbidden(x.Name.Name) {
				pos := fset.Position(x.Pos())
				*forbiddenFuncs = append(*forbiddenFuncs, fmt.Sprintf("  %s:%d: func %s", pos.Filename, pos.Line, x.Name.Name))
			}
		case *ast.ValueSpec:
			for _, ident := range x.Names {
				if ident != nil && isForbidden(ident.Name) {
					pos := fset.Position(ident.Pos())
					*forbiddenFuncs = append(*forbiddenFuncs, fmt.Sprintf("  %s:%d: var %s", pos.Filename, pos.Line, ident.Name))
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok && isForbidden(ident.Name) {
					pos := fset.Position(ident.Pos())
					*forbiddenFuncs = append(*forbiddenFuncs, fmt.Sprintf("  %s:%d: %s :=", pos.Filename, pos.Line, ident.Name))
				}
			}
		}
		return true
	})
}

func checkForForbiddenStrings(fset *token.FileSet, file *ast.File, forbiddenStrings *[]string) {
	forbiddenSubstrings := []string{
		"reset by peer",
		"forcibly closed",
		"aborted by the software",
		"actively refused",
		"connection refused",
	}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		valLower := strings.ToLower(val)
		for _, substr := range forbiddenSubstrings {
			if strings.Contains(valLower, substr) {
				pos := fset.Position(lit.Pos())
				*forbiddenStrings = append(*forbiddenStrings, fmt.Sprintf("  %s:%d: %s (matches %q)", pos.Filename, pos.Line, lit.Value, substr))
			}
		}
		return true
	})
}


// --- Pillar 3: Cross-Component Boundaries & Precedence ---

func TestClassifyNetErr_TypedPrecedenceAndJoinedTimeouts(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected string
	}{
		{
			name:     "ECONNREFUSED wrapped in fmt.Errorf -> connect_error",
			err:      fmt.Errorf("forcibly closed: %w", syscall.ECONNREFUSED),
			expected: "connect_error",
		},
		{
			name:     "Winsock 10061 wrapped in fmt.Errorf -> connect_error",
			err:      fmt.Errorf("aborted by the software: %w", syscall.Errno(10061)),
			expected: "connect_error",
		},
		{
			name:     "io.EOF wrapped in fmt.Errorf -> eof",
			err:      fmt.Errorf("reset by peer: %w", io.EOF),
			expected: "eof",
		},
		{
			name:     "errors.Join OpError(ECONNRESET) + os.ErrDeadlineExceeded -> timeout",
			err:      errors.Join(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, os.ErrDeadlineExceeded),
			expected: "timeout",
		},
		{
			name: "errors.Join stubTimeoutNetErr(non-timeout) + stubTimeoutNetErr(timeout) -> timeout",
			err: errors.Join(
				stubTimeoutNetErr{msg: "non-timeout", timeout: false},
				stubTimeoutNetErr{msg: "timed out", timeout: true},
			),
			expected: "timeout",
		},
		{
			name: "errors.Join OpError(EINVAL) + stubTimeoutNetErr(timeout) -> timeout",
			err: errors.Join(
				&net.OpError{Op: "read", Net: "tcp", Err: syscall.EINVAL},
				stubTimeoutNetErr{msg: "timed out", timeout: true},
			),
			expected: "timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyNetErr(tt.err, "fallback")
			if got != tt.expected {
				t.Errorf("ClassifyNetErr(%v) = %q; want %q", tt.err, got, tt.expected)
			}
		})
	}
}

// --- Pillar 4: Adversarial Fail-Closed Gate Tests ---

func unwrapParenExpr(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isErrnoTypeExpr(expr ast.Expr) bool {
	switch e := unwrapParenExpr(expr).(type) {
	case *ast.Ident:
		return strings.EqualFold(e.Name, "errno")
	case *ast.SelectorExpr:
		return e.Sel != nil && strings.EqualFold(e.Sel.Name, "errno")
	default:
		return false
	}
}

func parseForbiddenWinsockInt(expr ast.Expr) (int64, bool) {
	lit, ok := unwrapParenExpr(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	val, err := strconv.ParseInt(lit.Value, 0, 64)
	if err != nil {
		return 0, false
	}
	switch val {
	case 10053, 10054, 10061:
		return val, true
	default:
		return 0, false
	}
}

// checkForForbiddenErrnoExprs detects in non-test Go ASTs:
// (1) *ast.SelectorExpr where Sel.Name (case-insensitive) is ECONNRESET, EPIPE, ECONNABORTED, ECONNREFUSED, or starts with WSAECONN,
// (2) *ast.Ident referencing WSAECONN* constants, and
// (3) Winsock Errno(10053), Errno(10054), Errno(10061) conversions (e.g. syscall.Errno(10053) or hex 0x2745),
// typed/untyped ValueSpec constants/vars with 10053/10054/10061, or binary == / != comparisons against 10053, 10054, 10061.
func checkForForbiddenErrnoExprs(fset *token.FileSet, file *ast.File, violations *[]string) {
	forbiddenSelectors := map[string]bool{
		"econnreset":   true,
		"epipe":        true,
		"econnaborted": true,
		"econnrefused": true,
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if x.Sel != nil {
				selLower := strings.ToLower(x.Sel.Name)
				if forbiddenSelectors[selLower] {
					pos := fset.Position(x.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden selector .%s", pos.Filename, pos.Line, x.Sel.Name))
				} else if strings.HasPrefix(selLower, "wsaeconn") {
					pos := fset.Position(x.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden WSAECONN* selector .%s", pos.Filename, pos.Line, x.Sel.Name))
				}
			}
		case *ast.Ident:
			if strings.Contains(strings.ToLower(x.Name), "wsaeconn") {
				pos := fset.Position(x.Pos())
				*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden WSAECONN* identifier %s", pos.Filename, pos.Line, x.Name))
			}
		case *ast.CallExpr:
			if isErrnoTypeExpr(x.Fun) && len(x.Args) > 0 {
				if val, ok := parseForbiddenWinsockInt(x.Args[0]); ok {
					pos := fset.Position(x.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden Errno(%d)", pos.Filename, pos.Line, val))
				}
			}
		case *ast.ValueSpec:
			for _, v := range x.Values {
				if val, ok := parseForbiddenWinsockInt(v); ok {
					pos := fset.Position(v.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden Winsock constant/value %d", pos.Filename, pos.Line, val))
				}
			}
		case *ast.BinaryExpr:
			if x.Op == token.EQL || x.Op == token.NEQ {
				if val, ok := parseForbiddenWinsockInt(x.X); ok {
					pos := fset.Position(x.X.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden comparison against %d", pos.Filename, pos.Line, val))
				} else if val, ok := parseForbiddenWinsockInt(x.Y); ok {
					pos := fset.Position(x.Y.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden comparison against %d", pos.Filename, pos.Line, val))
				}
			}
		}
		return true
	})
}

// checkForForbiddenTimeoutExprs detects raw net.Error references and 0-arg .Timeout()
// method calls in non-test Go ASTs across cmd/ and internal/ outside internal/wireguard/.
func checkForForbiddenTimeoutExprs(fset *token.FileSet, file *ast.File, violations *[]string) {
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if ident, ok := x.X.(*ast.Ident); ok && ident.Name == "net" && x.Sel != nil && x.Sel.Name == "Error" {
				pos := fset.Position(x.Pos())
				*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden raw net.Error reference", pos.Filename, pos.Line))
			}
		case *ast.CallExpr:
			if len(x.Args) == 0 {
				if sel, ok := unwrapParenExpr(x.Fun).(*ast.SelectorExpr); ok && sel.Sel != nil && sel.Sel.Name == "Timeout" {
					pos := fset.Position(x.Pos())
					*violations = append(*violations, fmt.Sprintf("  %s:%d: forbidden raw .Timeout() call", pos.Filename, pos.Line))
				}
			}
		}
		return true
	})
}

func collectAllShadowNetErrViolations(fset *token.FileSet, file *ast.File) []string {
	var violations []string
	checkForForbiddenFuncs(fset, file, &violations)
	checkForForbiddenStrings(fset, file, &violations)
	checkForForbiddenErrnoExprs(fset, file, &violations)
	checkForForbiddenTimeoutExprs(fset, file, &violations)
	return violations
}

func TestNoShadowNetErrClassifiersASTNegativeControls(t *testing.T) {
	negativeCases := []struct {
		name string
		src  string
	}{
		{
			name: "func_isNetResetErr",
			src: `package foo
func isNetResetErr(err error) bool { return false }`,
		},
		{
			name: "string_connection_refused",
			src: `package foo
const s = "dial tcp: connection refused"`,
		},
		{
			name: "selector_syscall_ECONNRESET",
			src: `package foo
import "syscall"
var x = syscall.ECONNRESET`,
		},
		{
			name: "selector_syscall_EPIPE",
			src: `package foo
import "syscall"
var y = syscall.EPIPE`,
		},
		{
			name: "call_syscall_Errno_10053",
			src: `package foo
import "syscall"
var z = syscall.Errno(10053)`,
		},
		{
			name: "call_syscall_Errno_hex_10054",
			src: `package foo
import "syscall"
var z = (syscall.Errno)(0x2746)`,
		},
		{
			name: "selector_WSAECONNREFUSED",
			src: `package foo
import "golang.org/x/sys/windows"
var z = windows.WSAECONNREFUSED`,
		},
		{
			name: "func_classifyTLSNetErr",
			src: `package foo
func classifyTLSNetErr(err error) string { return "error" }`,
		},
		{
			name: "func_classifyStartTLSNetErr",
			src: `package foo
func classifyStartTLSNetErr(err error) string { return "error" }`,
		},
		{
			name: "func_isNetRefusedErr",
			src: `package foo
func isNetRefusedErr(err error) bool { return false }`,
		},
		{
			name: "func_hasTimeoutNetErr",
			src: `package foo
func hasTimeoutNetErr(err error) bool { return false }`,
		},
		{
			name: "raw_net_Error_and_Timeout_call",
			src: `package foo
import "net"
func f() {
	var ne net.Error
	_ = ne.Timeout()
}`,
		},
		{
			name: "raw_anon_Timeout_method_call",
			src: `package foo
func f(x interface{ Timeout() bool }) bool { return x.Timeout() }`,
		},
	}

	for _, tc := range negativeCases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			astFile, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", tc.name, err)
			}
			got := collectAllShadowNetErrViolations(fset, astFile)
			if len(got) == 0 {
				t.Fatalf("%s: expected AST anti-clone gate to catch synthetic violation, got 0 violations", tc.name)
			}
		})
	}

	t.Run("positive_control_wireguard_callers_clean", func(t *testing.T) {
		positiveSrc := `package foo
import (
	"time"
	"github.com/NullEgress/PQCMap/internal/wireguard"
)
type opts struct { Timeout time.Duration }
func handle(err error, o opts) string {
	_ = o.Timeout
	if wireguard.IsNetResetErr(err) || wireguard.IsNetRefusedErr(err) || wireguard.HasTimeoutNetErr(err) {
		return wireguard.ClassifyNetErr(err, "connect_error")
	}
	return "ok"
}`
		fset := token.NewFileSet()
		astFile, err := parser.ParseFile(fset, "positive_control.go", positiveSrc, 0)
		if err != nil {
			t.Fatalf("parse positive control: %v", err)
		}
		if got := collectAllShadowNetErrViolations(fset, astFile); len(got) > 0 {
			t.Fatalf("positive control should produce 0 violations, got:\n%s", strings.Join(got, "\n"))
		}
	})
}
