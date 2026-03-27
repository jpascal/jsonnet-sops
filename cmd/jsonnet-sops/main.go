package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/getsops/sops/v3/decrypt"
	"github.com/google/go-jsonnet"
	"github.com/google/go-jsonnet/ast"
	"gopkg.in/yaml.v2"
)

func main() {
	flag.Parse()
	jsonnetFileName := flag.Arg(0)
	if jsonnetFileName == "" {
		fmt.Println(errors.New("file name is required"))
		os.Exit(1)
	}
	vm := jsonnet.MakeVM()
	vm.NativeFunction(&jsonnet.NativeFunction{
		Name: "secrets",
		Func: func(args []interface{}) (interface{}, error) {
			fileName, format := args[0].(string), strings.ToUpper(args[1].(string))
			result, err := decrypt.File(fileName, format)
			if err != nil {
				return nil, err
			}
			var object map[string]any
			switch format {
			case "YAML":
				err = yaml.Unmarshal(result, &object)
			case "JSON":
				err = json.Unmarshal(result, &object)
			default:
				return nil, errors.New(fmt.Sprintf("unsupported format: %s", format))
			}
			if err != nil {
				return nil, err
			}
			return object, nil
		},
		Params: ast.Identifiers{"path", "format"},
	})

	jsonnetFile, err := os.Open(jsonnetFileName)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer jsonnetFile.Close()

	jsonnetSnippet, err := io.ReadAll(jsonnetFile)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	result, err := vm.EvaluateAnonymousSnippet(jsonnetFile.Name(), string(jsonnetSnippet))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println(result)
}
