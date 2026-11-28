package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	fset := token.NewFileSet()
	prod, tests := map[string]int{}, map[string]int{}
	type declaration struct{ name, position string; method bool }
	var declarations []declaration
	files, lines := 0, 0
	for _, root := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") { return err }
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil { return err }
			count := prod
			isTest := strings.HasSuffix(path, "_test.go")
			if isTest { count = tests } else { files++; lines += fset.File(f.Pos()).LineCount() }
			ast.Inspect(f, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok { count[s.Sel.Name]++ }
				if !isTest {
					if fn, ok := n.(*ast.FuncDecl); ok && fn.Name.IsExported() {
						declarations = append(declarations, declaration{fn.Name.Name, fset.Position(fn.Pos()).String(), fn.Recv != nil})
					}
				}
				return true
			})
			return nil
		})
		if err != nil { panic(err) }
	}
	sort.Slice(declarations, func(i,j int) bool { return declarations[i].position < declarations[j].position })
	fmt.Printf("Файлов Go: %d, строк: %d\n", files, lines)
	for _, d := range declarations {
		if d.method && prod[d.name] == 0 { fmt.Printf("%s %s: вызовов selector в production=0, в тестах=%d\n",d.position,d.name,tests[d.name]) }
	}
}
