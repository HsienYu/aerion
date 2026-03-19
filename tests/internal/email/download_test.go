package email_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hkdb/aerion/internal/email"
	"github.com/hkdb/aerion/internal/message"
)

func TestSanitizeAttachmentFilename(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "normal filename", input: "report.pdf", want: "report.pdf"},
		{name: "unix traversal", input: "../../etc/passwd", want: "passwd"},
		{name: "windows traversal", input: `..\..\secret.txt`, want: "secret.txt"},
		{name: "empty after cleanup falls back", input: "\x00", want: "attachment.bin"},
		{name: "dot path falls back", input: ".", want: "attachment.bin"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := email.SanitizeAttachmentFilename(tt.input)
			if got != tt.want {
				t.Fatalf("SanitizeAttachmentFilename(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestSaveAttachmentStaysWithinAttachmentRootAndUsesSanitizedFilename(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	downloader := email.NewAttachmentDownloader(root)

	att := &message.Attachment{
		MessageID: "abc123",
		Filename:  "../../outside.txt",
	}

	savedPath, err := downloader.SaveAttachment(att, []byte("hello"), "")
	if err != nil {
		t.Fatalf("SaveAttachment returned error: %v", err)
	}

	rel, err := filepath.Rel(root, savedPath)
	if err != nil {
		t.Fatalf("filepath.Rel failed: %v", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		t.Fatalf("saved path escaped root: root=%q saved=%q rel=%q", root, savedPath, rel)
	}

	if filepath.Base(savedPath) != "outside.txt" {
		t.Fatalf("unexpected filename: got %q, want %q", filepath.Base(savedPath), "outside.txt")
	}

	content, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatalf("failed reading saved file: %v", err)
	}
	if string(content) != "hello" {
		t.Fatalf("saved content mismatch: got %q, want %q", string(content), "hello")
	}
}

func TestSaveAttachmentHandlesInvalidOrShortMessageID(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	downloader := email.NewAttachmentDownloader(root)

	att := &message.Attachment{
		MessageID: "?",
		Filename:  "file.txt",
	}

	savedPath, err := downloader.SaveAttachment(att, []byte("x"), "")
	if err != nil {
		t.Fatalf("SaveAttachment returned error: %v", err)
	}

	if filepath.Base(filepath.Dir(savedPath)) != "unknown" {
		t.Fatalf("unexpected message directory: got %q, want %q", filepath.Base(filepath.Dir(savedPath)), "unknown")
	}
}
