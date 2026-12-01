package imagevariant_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"testing"

	"github.com/RCooLeR/kit/imagevariant"
)

var limits = imagevariant.Limits{MaxInputBytes: 8 << 20, MaxPixels: 1280 * 1280, MaxOutputBytes: 8 << 20}

func fixture(t *testing.T, width, height int) []byte {
	t.Helper()
	pixels := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			pixels.SetRGBA(x, y, color.RGBA{uint8(x * 13), uint8(y * 17), uint8(x + y), 255})
		}
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, pixels, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
func source(data []byte, width, height int) imagevariant.Source {
	sum := sha256.Sum256(data)
	return imagevariant.Source{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Width: width, Height: height}
}

func TestContainDimensions(t *testing.T) {
	for _, tc := range []struct{ w, h, mw, mh, wantW, wantH int }{
		{1280, 720, 320, 1280, 320, 180}, {640, 1280, 320, 1280, 320, 640}, {100, 50, 320, 1280, 100, 50},
		{1280, 1, 320, 1280, 320, 1}, {1, 1280, 320, 480, 1, 480}, {1025, 1025, 640, 1280, 640, 640},
	} {
		got, err := imagevariant.Fit(tc.w, tc.h, imagevariant.Recipe{MaxWidth: tc.mw, MaxHeight: tc.mh, Quality: 82})
		if err != nil || got.Width != tc.wantW || got.Height != tc.wantH {
			t.Fatalf("%+v: %+v %v", tc, got, err)
		}
		if got.Width > tc.w || got.Height > tc.h {
			t.Fatal("upscaled source")
		}
	}
	for _, recipe := range []imagevariant.Recipe{{}, {MaxWidth: 320, MaxHeight: 1280, Quality: 101}, {MaxWidth: 8193, MaxHeight: 1280, Quality: 82}} {
		if _, err := imagevariant.Fit(10, 10, recipe); !errors.Is(err, imagevariant.ErrInvalid) {
			t.Fatalf("invalid recipe: %v", err)
		}
	}
	if _, err := imagevariant.Fit(int(^uint(0)>>1), 2, imagevariant.Recipe{MaxWidth: 320, MaxHeight: 1280, Quality: 82}); !errors.Is(err, imagevariant.ErrLimit) {
		t.Fatalf("overflowing dimensions: %v", err)
	}
}

func TestTransformStripsMetadataAndReturnsActualPixels(t *testing.T) {
	data := fixture(t, 96, 64)
	metadata := []byte("Exif\x00\x00private-gps-fixture")
	segment := []byte{0xff, 0xe1, 0, 0}
	binary.BigEndian.PutUint16(segment[2:], uint16(len(metadata)+2))
	data = append(append(append(append([]byte{}, data[:2]...), segment...), metadata...), data[2:]...)
	data = append(data, []byte("private-trailing-fixture")...)
	info := source(data, 96, 64)
	recipe := imagevariant.Recipe{MaxWidth: 48, MaxHeight: 1280, Quality: 82}
	first, err := imagevariant.Transform(t.Context(), bytes.NewReader(data), info, recipe, limits)
	if err != nil {
		t.Fatal(err)
	}
	if first.Width != 48 || first.Height != 32 {
		t.Fatalf("wrong dimensions: %+v", first)
	}
	if bytes.Contains(first.JPEG, metadata) || bytes.Contains(first.JPEG, []byte("private-trailing-fixture")) {
		t.Fatal("copied source metadata")
	}
	config, err := jpeg.DecodeConfig(bytes.NewReader(first.JPEG))
	if err != nil || config.Width != 48 || config.Height != 32 {
		t.Fatal("encoded dimensions disagree")
	}
	if _, err := jpeg.Decode(bytes.NewReader(first.JPEG)); err != nil {
		t.Fatal(err)
	}
	if source(first.JPEG, 48, 32).SHA256 != first.SHA256 {
		t.Fatal("encoded digest disagrees")
	}
	second, err := imagevariant.Transform(t.Context(), bytes.NewReader(data), info, recipe, limits)
	if err != nil || !bytes.Equal(first.JPEG, second.JPEG) || first.SHA256 != second.SHA256 {
		t.Fatal("same processing contract changed bytes")
	}
}

func TestSourceAndOutputLimitsReturnNoPartialResult(t *testing.T) {
	data := fixture(t, 32, 24)
	good := source(data, 32, 24)
	recipe := imagevariant.Recipe{MaxWidth: 16, MaxHeight: 1280, Quality: 82}
	for _, kind := range []string{"hash", "short", "long", "dimensions", "input-limit", "pixels-limit", "output-limit", "invalid-limits", "not-jpeg"} {
		t.Run(kind, func(t *testing.T) {
			info, bounds, input := good, limits, data
			want := imagevariant.ErrSource
			switch kind {
			case "hash":
				info.SHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			case "short":
				info.Size--
			case "long":
				info.Size++
			case "dimensions":
				info.Width++
			case "input-limit":
				bounds.MaxInputBytes = info.Size - 1
				want = imagevariant.ErrLimit
			case "pixels-limit":
				bounds.MaxPixels = 32*24 - 1
				want = imagevariant.ErrLimit
			case "output-limit":
				bounds.MaxOutputBytes = 8
				want = imagevariant.ErrLimit
			case "invalid-limits":
				bounds.MaxPixels = 0
				want = imagevariant.ErrInvalid
			case "not-jpeg":
				var out bytes.Buffer
				if err := png.Encode(&out, image.NewRGBA(image.Rect(0, 0, 32, 24))); err != nil {
					t.Fatal(err)
				}
				input = out.Bytes()
				info = source(input, 32, 24)
				want = imagevariant.ErrFormat
			}
			result, err := imagevariant.Transform(t.Context(), bytes.NewReader(input), info, recipe, bounds)
			if !errors.Is(err, want) || len(result.JPEG) != 0 || result.SHA256 != "" {
				t.Fatalf("partial result or wrong error: %v", err)
			}
		})
	}
}

func TestHeaderMustMatchPinnedSafeDimensionsBeforeDecode(t *testing.T) {
	data := fixture(t, 8, 8)
	// Alter SOF dimensions, retaining a small encoded input. Decoding this header
	// would allocate far beyond the caller's limit if config were trusted later.
	changed := false
	for i := 2; i+9 < len(data); i++ {
		if data[i] == 0xff && (data[i+1] == 0xc0 || data[i+1] == 0xc2) {
			binary.BigEndian.PutUint16(data[i+5:i+7], 65535)
			binary.BigEndian.PutUint16(data[i+7:i+9], 65535)
			changed = true
			break
		}
	}
	if !changed {
		t.Fatal("fixture lacks JPEG frame")
	}
	result, err := imagevariant.Transform(t.Context(), bytes.NewReader(data), source(data, 8, 8), imagevariant.Recipe{MaxWidth: 4, MaxHeight: 4, Quality: 82}, limits)
	if !errors.Is(err, imagevariant.ErrSource) || len(result.JPEG) != 0 {
		t.Fatalf("decoded an unpinned header: %v", err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
func TestCancellationBeforeReadAndDuringInput(t *testing.T) {
	data := fixture(t, 32, 24)
	info := source(data, 32, 24)
	recipe := imagevariant.Recipe{MaxWidth: 16, MaxHeight: 16, Quality: 82}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	read := false
	result, err := imagevariant.Transform(ctx, readerFunc(func([]byte) (int, error) { read = true; return 0, io.EOF }), info, recipe, limits)
	if !errors.Is(err, context.Canceled) || read || len(result.JPEG) != 0 {
		t.Fatal("cancelled work read source or returned bytes")
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	reader := bytes.NewReader(data)
	result, err = imagevariant.Transform(ctx, readerFunc(func(p []byte) (int, error) { n, err := reader.Read(p); cancel(); return n, err }), info, recipe, limits)
	if !errors.Is(err, context.Canceled) || len(result.JPEG) != 0 {
		t.Fatal("input cancellation reached output")
	}
}
