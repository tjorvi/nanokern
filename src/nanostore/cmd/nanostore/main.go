package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/tjorvi/nanokern/src/nanostore"
)

const usage = `usage: nanostore ls [--from DIR|default]...
       nanostore pull IMAGE [--store DIR] [--platform linux/arm64]
       nanostore path REF [--from DIR|default]...
       nanostore inspect REF [--from DIR|default]...

Pull public images or read local OCI layouts. REF is a name, tag or sha256: digest.
Sources replace the default store and are searched in the order given.`

func run(args []string) error {
	var sources, words []string
	var store, platform string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch arg {
		case "-h", "--help":
			fmt.Println(usage)
			return nil
		case "--from", "--store", "--platform":
			if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
				return fmt.Errorf("%s requires a value", arg)
			}
			switch arg {
			case "--from":
				sources = append(sources, args[0])
			case "--store":
				if store != "" {
					return errors.New("choose one writable store")
				}
				store = args[0]
			case "--platform":
				platform = args[0]
			}
			args = args[1:]
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown flag %q", arg)
			}
			words = append(words, arg)
		}
	}
	if len(words) == 2 && words[0] == "pull" {
		if len(sources) > 0 {
			return errors.New("pull takes --store, not --from")
		}
		if platform == "" {
			platform = "linux/arm64"
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		path, err := nanostore.Pull(ctx, store, words[1], platform)
		if err != nil {
			return err
		}
		fmt.Println(path)
		return nil
	}
	if store != "" || platform != "" {
		return errors.New("--store and --platform are pull options")
	}
	if len(sources) == 0 {
		sources = []string{"default"}
	}
	switch {
	case len(words) == 1 && words[0] == "ls":
		for _, src := range sources {
			images, err := nanostore.List(src)
			if err != nil {
				return err
			}
			for _, img := range images {
				ref := img.Ref
				if len(img.Names) > 0 {
					ref = strings.Join(img.Names, ",")
				}
				if ref == "" {
					ref = "-"
				}
				fmt.Printf("%s\t%s\t%s\n", ref, img.Digest, img.Path)
			}
		}
		return nil
	case len(words) == 2 && (words[0] == "path" || words[0] == "inspect"):
		img, err := nanostore.Resolve(sources, words[1])
		if err != nil {
			return err
		}
		if words[0] == "path" {
			fmt.Println(img.Path)
			return nil
		}
		manifest, err := img.Manifest()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(manifest)
	default:
		return errors.New(usage)
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "nanostore:", err)
		os.Exit(1)
	}
}
