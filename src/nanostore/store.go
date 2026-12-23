// Package nanostore pulls and reads local OCI image layouts without a daemon or database.
package nanostore

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func DefaultDir() (string, error) {
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		data = filepath.Join(home, ".local", "share")
	}
	return filepath.Abs(filepath.Join(data, "nanostore"))
}

type Image struct {
	Names  []string `json:"names,omitempty"`
	Path   string   `json:"path"`
	Ref    string   `json:"ref,omitempty"`
	Digest string   `json:"digest"`
	Size   int64    `json:"size"`
}

var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func metadata(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return root.ReadFile(name)
}

func layout(dir string) ([]Image, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	marker, err := metadata(root, "oci-layout")
	if err != nil {
		return nil, err
	}
	var version ocispec.ImageLayout
	if json.Unmarshal(marker, &version) != nil || version.Version != ocispec.ImageLayoutVersion {
		return nil, fmt.Errorf("%s: unsupported OCI layout", dir)
	}
	data, err := metadata(root, "index.json")
	if err != nil {
		return nil, err
	}
	var index ocispec.Index
	if json.Unmarshal(data, &index) != nil || index.SchemaVersion != 2 || index.Manifests == nil {
		return nil, fmt.Errorf("%s: invalid OCI index", dir)
	}
	var images []Image
	for _, d := range index.Manifests {
		if !digestPattern.MatchString(d.Digest.String()) || d.Size < 0 {
			return nil, fmt.Errorf("%s: invalid or unsupported OCI descriptor", dir)
		}
		images = append(images, Image{Path: dir, Ref: d.Annotations[ocispec.AnnotationRefName], Digest: d.Digest.String(), Size: d.Size})
	}
	return images, nil
}

// List reads a layout or the immediate layout directories in a store.
// Ignore private consumer caches and temporary directories.
func List(source string) ([]Image, error) {
	if source == "default" {
		dir, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		source = dir
		if _, err = os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
	}
	dir, err := filepath.Abs(source)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(dir, "oci-layout")); err == nil {
		return layout(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	// Read link text only. A name may select an existing digest in this
	// store, never an arbitrary path supplied by another writer.
	names := map[string][]string{}
	aliases := filepath.Join(dir, ".refs")
	if info, err := os.Lstat(aliases); err == nil && info.IsDir() {
		links, err := os.ReadDir(aliases)
		if err != nil {
			return nil, err
		}
		for _, link := range links {
			target, err := os.Readlink(filepath.Join(aliases, link.Name()))
			if err != nil {
				continue
			}
			name, err := url.PathUnescape(link.Name())
			if err == nil {
				names[target] = append(names[target], name)
			}
		}
	}
	var out []Image
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, err := os.Lstat(filepath.Join(path, "oci-layout")); errors.Is(err, os.ErrNotExist) {
			continue
		}
		// A pull publishes index.json last.
		if _, err := os.Lstat(filepath.Join(path, "index.json")); errors.Is(err, os.ErrNotExist) {
			continue
		}
		images, err := layout(path)
		if err != nil {
			return nil, err
		}
		for i, img := range images {
			if img.Digest == "sha256:"+entry.Name() {
				images[i].Names = names["../"+entry.Name()]
			}
		}
		out = append(out, images...)
	}
	return out, nil
}

// Resolve searches in source order. Never choose between different digests
// with the same local name in one source.
func Resolve(sources []string, ref string) (Image, error) {
	if ref == "" {
		return Image{}, errors.New("empty reference")
	}
	canonical, parseErr := reference(ref)
	for _, source := range sources {
		images, err := List(source)
		if err != nil {
			return Image{}, err
		}
		var match Image
		if parseErr == nil && !strings.HasPrefix(ref, "sha256:") {
			for _, img := range images {
				if slices.Contains(img.Names, canonical.String()) {
					return img, nil
				}
			}
		}
		for _, img := range images {
			byName := !strings.HasPrefix(ref, "sha256:") && (ref == img.Ref || ref == filepath.Base(img.Path))
			if ref != img.Digest && !byName {
				continue
			}
			if match.Path != "" && match.Digest != img.Digest {
				return Image{}, fmt.Errorf("ambiguous reference %q in %s, use a full digest", ref, source)
			}
			if match.Path == "" {
				match = img
			}
		}
		if match.Path != "" {
			return match, nil
		}
	}
	return Image{}, fmt.Errorf("no local image matches %q", ref)
}

// Manifest checks the index descriptor before returning the original OCI JSON.
// Layer contents are never opened.
func (img Image) Manifest() (json.RawMessage, error) {
	if !digestPattern.MatchString(img.Digest) {
		return nil, errors.New("expected a SHA-256 digest")
	}
	root, err := os.OpenRoot(img.Path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := metadata(root, "blobs/sha256/"+strings.TrimPrefix(img.Digest, "sha256:"))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != img.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != img.Digest || !json.Valid(data) {
		return nil, fmt.Errorf("invalid manifest for %s", img.Digest)
	}
	return data, nil
}
