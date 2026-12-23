package nanostore

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/memory"
)

// An in-memory public repository exercises the real ORAS graph copy without
// external credentials, network access or host container tooling.
func fixture(t *testing.T, layer string, missing bool) (*memory.Store, ocispec.Descriptor) {
	t.Helper()
	src := memory.New()
	push := func(media string, data []byte) ocispec.Descriptor {
		d := content.NewDescriptorFromBytes(media, data)
		if err := src.Push(t.Context(), d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	config := push(ocispec.MediaTypeImageConfig, []byte(`{"os":"linux","architecture":"arm64"}`))
	blob := content.NewDescriptorFromBytes(ocispec.MediaTypeImageLayer, []byte(layer))
	if !missing {
		push(blob.MediaType, []byte(layer))
	}
	m := ocispec.Manifest{MediaType: ocispec.MediaTypeImageManifest, Config: config, Layers: []ocispec.Descriptor{blob}}
	m.SchemaVersion = 2
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	d := push(m.MediaType, data)
	if err := src.Tag(t.Context(), d, "latest"); err != nil {
		t.Fatal(err)
	}
	return src, blob
}

func TestPull(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir, _ := DefaultDir()
	if items, err := List("default"); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("read created a store")
	}
	ref, err := reference("alpine")
	if err != nil || ref.String() != "docker.io/library/alpine:latest" {
		t.Fatal(ref, err)
	}
	src, layer := fixture(t, "example", false)
	path, err := pull(t.Context(), "default", src, ref, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alpine", "alpine:latest", ref.String(), "sha256:" + filepath.Base(path)} {
		img, err := Resolve([]string{"default"}, name)
		if err != nil || img.Path != path {
			t.Fatal(name, img, err)
		}
		if _, err := img.Manifest(); err != nil {
			t.Fatal(err)
		}
	}
	if again, err := pull(t.Context(), dir, src, ref, "linux/arm64"); err != nil || again != path {
		t.Fatal(again, err)
	}
	if _, err := pull(t.Context(), dir, src, ref, "linux/amd64"); err == nil {
		t.Fatal("wrong architecture accepted")
	}
	broken, _ := fixture(t, "missing", true)
	if _, err := pull(t.Context(), dir, broken, ref, "linux/arm64"); err == nil {
		t.Fatal("incomplete pull succeeded")
	}
	if img, err := Resolve([]string{dir}, "alpine"); err != nil || img.Path != path {
		t.Fatal("failed pull changed tag")
	}
	blob := filepath.Join(path, "blobs", "sha256", layer.Digest.Encoded())
	if err := os.Chmod(blob, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := pull(t.Context(), dir, src, ref, "linux/arm64"); err == nil {
		t.Fatal("corrupt cache accepted")
	}
	newer, _ := fixture(t, "new", false)
	updated, err := pull(t.Context(), dir, newer, ref, "linux/arm64")
	if err != nil || updated == path {
		t.Fatal(updated, err)
	}
	if img, err := Resolve([]string{dir}, "alpine"); err != nil || img.Path != updated {
		t.Fatal("tag did not advance")
	}
	if _, err := Resolve([]string{dir}, "latest"); err == nil {
		t.Fatal("ambiguous local tag accepted")
	}
	if img, err := Resolve([]string{path, updated}, "latest"); err != nil || img.Path != path {
		t.Fatal("wrong source order")
	}
}
