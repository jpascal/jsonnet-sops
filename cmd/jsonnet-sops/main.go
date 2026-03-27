package main

import (
	"bytes"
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
	outputFormat := flag.String("output", "json", "output format (yaml/json)")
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
				return nil, errors.New(fmt.Sprintf("unsupported secrets format: %s", format))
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

	var documents []map[string]any

	if err := json.Unmarshal([]byte(result), &documents); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	encoder, err := NewStreamEncoder(*outputFormat)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	for _, document := range documents {
		if err := encoder.Write(document); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}
	fmt.Print(encoder.String())
}

type DocumentEncoder interface {
	Encode(document any) (err error)
}

type Encoder struct {
	buffer  *bytes.Buffer
	encoder DocumentEncoder
	json    bool
}

func NewStreamEncoder(format string) (*Encoder, error) {
	encoder := Encoder{
		buffer: bytes.NewBuffer(nil),
		json:   false,
	}

	switch strings.ToUpper(format) {
	case "YAML":
		encoder.encoder = yaml.NewEncoder(encoder.buffer)
	case "JSON":
		enc := json.NewEncoder(encoder.buffer)
		enc.SetIndent("", "    ")
		encoder.json = true
		encoder.encoder = enc
	default:
		fmt.Println(errors.New(fmt.Sprintf("unsupported encoder format: %s", format)))
		os.Exit(1)
	}
	return &encoder, nil
}

func (e *Encoder) Write(object any) error {
	if e.json {
		_, err := e.buffer.WriteString("---\n")
		if err != nil {
			return err
		}
	}
	return e.encoder.Encode(object)
}

func (e *Encoder) String() string {
	return e.buffer.String()
}
