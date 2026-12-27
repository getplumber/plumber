package model

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

type Config struct {
	Path string
}

func ParseConfig(path string, data []byte) (*Config, error) {
	var tables map[string]any
	if err := toml.Unmarshal(bytes.TrimPrefix(data, []byte("\ufeff")), &tables); err != nil {
		return nil, syntaxError(err)
	}
	return &Config{Path: path}, nil
}

func syntaxError(err error) error {
	if decode, ok := errors.AsType[*toml.DecodeError](err); ok {
		line, _ := decode.Position()
		return fmt.Errorf("line %d: %w", line, err)
	}
	return err
}
