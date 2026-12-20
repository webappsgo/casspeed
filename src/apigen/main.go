package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/casapps/casspeed/src/graphql"
	"github.com/casapps/casspeed/src/swagger"
)

func main() {
	outputRoot := flag.String("output-dir", "", "project root or generated candidate root")
	check := flag.Bool("check", false, "generate under PROJECT_TMP_DIR and compare committed snapshots")
	flag.Parse()
	if *check {
		if *outputRoot != "" {
			fatal(errors.New("-check and -output-dir cannot be used together"))
		}
		if err := checkSnapshots(); err != nil {
			fatal(err)
		}
		return
	}
	if *outputRoot == "" {
		fatal(errors.New("-output-dir is required"))
	}
	if err := generate(*outputRoot); err != nil {
		fatal(err)
	}
}

func checkSnapshots() error {
	projectTemp := os.Getenv("PROJECT_TMP_DIR")
	if projectTemp == "" {
		return errors.New("PROJECT_TMP_DIR is required for snapshot comparison")
	}
	candidate, cleanup, err := newSnapshotCandidate(projectTemp)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := generate(candidate); err != nil {
		return err
	}
	for _, path := range []string{"src/swagger/openapi.json", "src/graphql/schema.graphql"} {
		generated, err := os.ReadFile(filepath.Join(candidate, path))
		if err != nil {
			return err
		}
		committed, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read committed API snapshot %s: %w", path, err)
		}
		if !bytes.Equal(generated, committed) {
			return fmt.Errorf("generated API snapshot drift: %s", path)
		}
	}
	return nil
}

func newSnapshotCandidate(projectTemp string) (string, func(), error) {
	runs := filepath.Join(projectTemp, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", nil, err
	}
	runDirectory, err := os.MkdirTemp(runs, "run-")
	if err != nil {
		return "", nil, err
	}
	candidate := filepath.Join(runDirectory, "generated-api")
	if err := os.Mkdir(candidate, 0700); err != nil {
		_ = os.RemoveAll(runDirectory)
		return "", nil, err
	}
	return candidate, func() { _ = os.RemoveAll(runDirectory) }, nil
}

func generate(outputRoot string) error {
	openAPIPath := filepath.Join(outputRoot, "src", "swagger", "openapi.json")
	graphQLPath := filepath.Join(outputRoot, "src", "graphql", "schema.graphql")
	openAPI, err := json.MarshalIndent(swagger.SpecDocument(nil, "/api/v1"), "", "  ")
	if err != nil {
		return err
	}
	openAPI = append(openAPI, '\n')
	if err := writeGenerated(openAPIPath, openAPI); err != nil {
		return err
	}
	return writeGenerated(graphQLPath, []byte(graphql.GeneratedSchema()))
}

func writeGenerated(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, content, 0644)
}

func fatal(err error) {
	_, _ = os.Stderr.WriteString("generate API snapshots: " + err.Error() + "\n")
	os.Exit(1)
}
