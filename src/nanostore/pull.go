package nanostore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote"
)

// Expand Docker Hub shorthand without confusing an image tag with a port.
func reference(name string) (registry.Reference, error) {
	first, _, slash := strings.Cut(name, "/")
	if !slash || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		name = "docker.io/" + name
	}
	if repo, ok := strings.CutPrefix(name, "docker.io/"); ok && !strings.Contains(repo, "/") {
		name = "docker.io/library/" + repo
	}
	ref, err := registry.ParseReference(name)
	ref.Reference = ref.ReferenceOrDefault()
	return ref, err
}

// Pull fetches one platform anonymously. Publish the complete OCI directory
// before moving the local name. Existing layouts are never edited.
func Pull(ctx context.Context, store, name, platform string) (string, error) {
	ref, err := reference(name)
	if err != nil {
		return "", err
	}
	repo, err := remote.NewRepository(ref.Registry + "/" + ref.Repository)
	if err != nil {
		return "", err
	}
	return pull(ctx, store, repo, ref, platform)
}

func pull(ctx context.Context, store string, src oras.ReadOnlyTarget, ref registry.Reference, platform string) (string, error) {
	system, arch, ok := strings.Cut(platform, "/")
	if !ok || system == "" || arch == "" || strings.Contains(arch, "/") {
		return "", errors.New("expected platform OS/ARCH")
	}
	opts := oras.DefaultCopyOptions
	opts.WithTargetPlatform(&ocispec.Platform{OS: system, Architecture: arch})
	root, err := src.Resolve(ctx, ref.Reference)
	if err != nil {
		return "", err
	}
	desc, err := opts.MapRoot(ctx, src, root)
	if err != nil {
		return "", fmt.Errorf("%s for %s: %w", ref.String(), platform, err)
	}
	if !digestPattern.MatchString(desc.Digest.String()) {
		return "", errors.New("expected a SHA-256 manifest")
	}
	if store == "" || store == "default" {
		store, err = DefaultDir()
	} else {
		store, err = filepath.Abs(store)
	}
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(store, 0700); err != nil {
		return "", err
	}
	dest := filepath.Join(store, desc.Digest.Encoded())
	stage, err := os.MkdirTemp(store, ".pull-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	published := false
	if _, err = os.Lstat(dest); errors.Is(err, os.ErrNotExist) {
		tmp := filepath.Join(stage, "image")
		dst, err := oci.NewWithContext(ctx, tmp)
		if err != nil {
			return "", err
		}
		if err = oras.CopyGraph(ctx, src, dst, desc, opts.CopyGraphOptions); err != nil {
			return "", err
		}
		if err = dst.Tag(ctx, desc, ref.Reference); err != nil {
			return "", err
		}
		if err = os.Rename(tmp, dest); err == nil {
			published = true
		} else if _, statErr := os.Lstat(dest); statErr != nil {
			return "", err
		}
	}
	info, err := os.Lstat(dest)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("invalid layout directory %s", dest)
	}
	image, err := Resolve([]string{dest}, desc.Digest.String())
	if err != nil {
		return "", err
	}
	data, err := image.Manifest()
	if err != nil {
		return "", err
	}
	// ORAS already verified fresh downloads. A pre-existing directory
	// could have been populated by another tool, or be incomplete.
	if !published {
		if err := verifyCached(dest, data); err != nil {
			return "", err
		}
	}
	// Names are ordinary relative links, so copying the store preserves them.
	aliases := filepath.Join(store, ".refs")
	if err = os.Mkdir(aliases, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if fi, err := os.Lstat(aliases); err != nil || !fi.IsDir() {
		return "", errors.New("invalid .refs directory")
	}
	link := filepath.Join(stage, "ref")
	if err = os.Symlink("../"+desc.Digest.Encoded(), link); err != nil {
		return "", err
	}
	if err = os.Rename(link, filepath.Join(aliases, url.PathEscape(ref.String()))); err != nil {
		return "", err
	}
	return dest, nil
}

func verifyCached(dir string, data []byte) error {
	var m ocispec.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, d := range append(m.Layers, m.Config) {
		if !digestPattern.MatchString(d.Digest.String()) || d.Size < 0 {
			return errors.New("invalid cached blob descriptor")
		}
		name := "blobs/sha256/" + d.Digest.Encoded()
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() != d.Size {
			return fmt.Errorf("missing or invalid cached blob %s", d.Digest)
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		r := content.NewVerifyReader(f, d)
		_, err = io.Copy(io.Discard, r)
		if err == nil {
			err = r.Verify()
		}
		f.Close()
		if err != nil {
			return fmt.Errorf("cached blob %s: %w", d.Digest, err)
		}
	}
	return nil
}
