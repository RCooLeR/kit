package offsite

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/RCooLeR/kit/s3/s3test"
)

func TestSideFiles(t *testing.T) {
	storage := s3test.New(t, bucket)
	storage.Region = "eu-central"
	b, err := NewBucket(BucketSettings{Address: storage.URL, Bucket: bucket, Folder: "area", Region: storage.Region, AccessKey: storage.AccessKey}, storage.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	dir := t.TempDir()
	f := NewFolder(dir, "testing")
	type destination interface {
		Place
		SideFiles
	}
	for name, place := range map[string]destination{"bucket": b, "folder": f} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			const key = "copy-checkpoint_123"
			if _, err := place.ReadSideFile(ctx, key); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("missing", err)
			}
			for _, invalid := range []string{"", "outside/area", "../file", "archive.tar", "-key", "a\\file"} {
				if _, err := place.ReadSideFile(ctx, invalid); !errors.Is(err, fs.ErrInvalid) {
					t.Fatal("read accepted", invalid)
				}
				if err := place.WriteSideFile(ctx, invalid, []byte("data")); !errors.Is(err, fs.ErrInvalid) {
					t.Fatal("write accepted", invalid)
				}
			}
			for _, data := range [][]byte{bytes.Repeat([]byte("value"), 300), []byte("last")} {
				if err := place.WriteSideFile(ctx, key, data); err != nil {
					t.Fatal(err)
				}
				got, err := place.ReadSideFile(ctx, key)
				if err != nil || !bytes.Equal(data, got) {
					t.Fatal("round trip", err)
				}
			}
			if err := place.WriteSideFile(ctx, key, make([]byte, MaxSideFile+1)); !errors.Is(err, fs.ErrInvalid) {
				t.Fatal("unbounded write")
			}
			c, cancel := context.WithCancel(ctx)
			cancel()
			if err := place.WriteSideFile(c, key, []byte("new")); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation", err)
			}
			got, err := place.ReadSideFile(ctx, key)
			if err != nil || string(got) != "last" {
				t.Fatal("old file replaced on failure")
			}
			list, err := place.List(ctx)
			if err != nil || len(list) != 0 {
				t.Fatal("listed among archives", err)
			}
		})
	}
	if err := os.Mkdir(filepath.Join(dir, ".other.side"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadSideFile(t.Context(), "other"); err == nil {
		t.Fatal("accepted a directory")
	}
}
