package main

import (
	"errors"
	"testing"
)

func TestInstallerURL(t *testing.T) {
	console := func() (string, error) { return "https://secrets.example.com", nil }
	noConsole := func() (string, error) { return "", errors.New("not signed in") }
	for _, c := range []struct {
		name, goos, mirror string
		console            func() (string, error)
		want, err          string
	}{
		{"console, unix", "linux", "", console, "https://secrets.example.com/cli/install.sh", ""},
		{"console, windows", "windows", "", console, "https://secrets.example.com/cli/install.ps1", ""},
		{"mirror wins", "darwin", "https://dl.example.com/adera/", console, "https://dl.example.com/adera/install.sh", ""},
		{"no console: GitHub", "windows", "", noConsole, releasesURL + "/install.ps1", ""},
		{"plain http console", "linux", "", func() (string, error) { return "http://localhost", nil }, "", "https"},
		{"plain http mirror", "linux", "http://dl.example.com", console, "", "https"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := installerURL(c.goos, c.mirror, c.console)
			if c.err != "" {
				if err == nil {
					t.Fatalf("want an error mentioning %q, got %q", c.err, got)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}
