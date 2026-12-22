package main

import (
	"errors"
	"io"

	"github.com/Miguel7293/PiM/internal/notices"
)

func licenses(args []string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("licenses: argumentos inesperados")
	}
	_, err := io.WriteString(stdout, notices.Text())
	return err
}
