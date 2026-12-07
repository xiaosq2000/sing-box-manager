package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/xiaosq2000/sing-box-manager/"

// allowedExternalImport enforces sbc's package dependency boundary:
// only internal/cli may import Cobra/pflag, only internal/tui may import
// Charmbracelet (and Windows VT syscall bindings), and all other packages stay
// standard-library-only. cgo ("C") is forbidden everywhere.
func allowedExternalImport(pkgRel, imp string) bool {
	if imp == "C" {
		return false
	}
	if strings.HasPrefix(imp, modulePrefix) {
		return true
	}
	first, _, _ := strings.Cut(imp, "/")
	if !strings.Contains(first, ".") {
		return true // Go standard library
	}
	switch pkgRel {
	case "internal/cli":
		return imp == "github.com/spf13/cobra" || imp == "github.com/spf13/pflag"
	case "internal/tui":
		return strings.HasPrefix(imp, "charm.land/lipgloss/v2") ||
			strings.HasPrefix(imp, "charm.land/bubbletea/v2") ||
			strings.HasPrefix(imp, "charm.land/bubbles/v2") ||
			strings.HasPrefix(imp, "github.com/charmbracelet/") ||
			imp == "golang.org/x/sys/windows"
	default:
		return false
	}
}

func walkNonTestGoFiles(t *testing.T, fn func(pkgRel, path string, fset *token.FileSet, file *ast.File)) {
	t.Helper()
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal"} {
		base := filepath.Join(root, dir)
		err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			fn(filepath.ToSlash(rel), path, fset, file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPackageDependencyBoundary(t *testing.T) {
	walkNonTestGoFiles(t, func(pkgRel, _ string, fset *token.FileSet, file *ast.File) {
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("%s: invalid import %s", fset.Position(spec.Pos()), spec.Path.Value)
			}
			if !allowedExternalImport(pkgRel, imp) {
				t.Errorf("%s: package %s may not import %q (keep non-cli/tui packages stdlib-only and cgo-free)",
					fset.Position(spec.Pos()), pkgRel, imp)
			}
		}
	})
}

func isPrivateUseRune(r rune) bool {
	return (r >= 0xE000 && r <= 0xF8FF) ||
		(r >= 0xF0000 && r <= 0xFFFFD) ||
		(r >= 0x100000 && r <= 0x10FFFD)
}

var forbiddenTUISelectors = map[string]string{
	"Color":                 "hardcoded lipgloss.Color bypasses ANSI 0-15 theme slots",
	"CompleteColor":         "hardcoded RGB/256 color bypasses ANSI 0-15 theme slots",
	"AdaptiveColor":         "adaptive color probes/hardcodes theme instead of ANSI 0-15 slots",
	"CompleteAdaptiveColor": "adaptive color probes/hardcodes theme instead of ANSI 0-15 slots",
	"ANSI256Color":          "256-color value bypasses ANSI 0-15 theme slots",
	"HasDarkBackground":     "OSC 11 terminal background probing is forbidden",
	"BackgroundColor":       "OSC 11 terminal background probing is forbidden",
}

func TestTUIConventions(t *testing.T) {
	walkNonTestGoFiles(t, func(_, _ string, fset *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				switch n.Kind {
				case token.STRING:
					s, err := strconv.Unquote(n.Value)
					if err != nil {
						return true
					}
					for _, r := range s {
						if isPrivateUseRune(r) {
							t.Errorf("%s: private-use/Nerd-Font glyph U+%04X is forbidden in sbc output",
								fset.Position(n.Pos()), r)
						}
					}
					for _, seq := range []string{"\x1b]11", "\x1b[38;2;", "\x1b[48;2;", "\x1b[38;5;", "\x1b[48;5;"} {
						if strings.Contains(s, seq) {
							t.Errorf("%s: forbidden terminal escape %q (no OSC 11 or hardcoded RGB/256 colors)",
								fset.Position(n.Pos()), seq)
						}
					}
				case token.CHAR:
					if s, err := strconv.Unquote(n.Value); err == nil {
						for _, r := range s {
							if isPrivateUseRune(r) {
								t.Errorf("%s: private-use/Nerd-Font rune U+%04X is forbidden in sbc output",
									fset.Position(n.Pos()), r)
							}
						}
					}
				}
			case *ast.SelectorExpr:
				if reason, bad := forbiddenTUISelectors[n.Sel.Name]; bad {
					if ident, ok := n.X.(*ast.Ident); ok && (ident.Name == "lipgloss" || ident.Name == "termenv" || ident.Name == "tea") {
						t.Errorf("%s: %s.%s is forbidden: %s",
							fset.Position(n.Pos()), ident.Name, n.Sel.Name, reason)
					}
				}
			}
			return true
		})
	})
}

// TestSafeTextTrimOrder prevents trimming before stripping ANSI/control bytes,
// which leaves whitespace wrapped inside escape sequences untrimmed.
func TestSafeTextTrimOrder(t *testing.T) {
	walkNonTestGoFiles(t, func(_, _ string, fset *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "SafeText" {
				return true
			}
			inner, ok := call.Args[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			innerSel, ok := inner.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if ident, ok := innerSel.X.(*ast.Ident); ok && ident.Name == "strings" && innerSel.Sel.Name == "TrimSpace" {
				t.Errorf("%s: call strings.TrimSpace after tui.SafeText, not before it",
					fset.Position(call.Pos()))
			}
			return true
		})
	})
}
