// Package imagevariant creates bounded, metadata-free JPEG variants from exact
// source bytes. It processes encoded pixels; EXIF orientation and authorization
// belong to the caller. It has no filesystem, HTTP, cache or background workers.
package imagevariant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/draw"
	"image/jpeg"
	"io"
	"strings"

	xdraw "golang.org/x/image/draw"
)

// Policy identifies the decoder/contain/resampling/encoding contract. Change it
// when changing processing behavior; callers include it with the exact recipe
// in their cache identity. Encoded-byte hashes remain the response validators.
const Policy = "jpeg-contain-v1"

// ContentType is the only encoded output media type.
const ContentType = "image/jpeg"

const (
	absoluteInputBytes  = 128 << 20
	absolutePixels      = 24_000_000
	absoluteOutputBytes = 32 << 20
	absoluteEdge        = 8192
)

var (
	// ErrInvalid indicates malformed source metadata, recipe or limits.
	ErrInvalid = errors.New("invalid JPEG variant contract")
	// ErrSource indicates that exact source bytes or dimensions disagree.
	ErrSource = errors.New("JPEG variant source integrity mismatch")
	// ErrFormat indicates an unsupported or malformed JPEG.
	ErrFormat = errors.New("JPEG variant requires a decodable JPEG")
	// ErrLimit indicates that an explicit resource bound was exceeded.
	ErrLimit = errors.New("JPEG variant exceeds its resource limit")
)

// Source pins the complete encoded source and the expected encoded dimensions.
// It does not grant access or assert that the caller approved these pixels.
type Source struct {
	SHA256        string
	Size          int64
	Width, Height int
}

// Recipe fits inside both bounds without cropping or upscaling. Quality is an
// explicit JPEG quality from 1 through 100. No other output format is supported.
type Recipe struct {
	MaxWidth, MaxHeight int
	Quality             int
}

// Limits must be positive and no greater than 128 MiB input, 24 megapixels and
// 32 MiB output. Callers should select substantially smaller application bounds.
type Limits struct {
	MaxInputBytes  int64
	MaxPixels      int
	MaxOutputBytes int64
}

// Dimensions is a contained image size in encoded pixels.
type Dimensions struct{ Width, Height int }

// Result owns a newly encoded JPEG and its actual dimensions and byte digest.
type Result struct {
	JPEG          []byte
	Width, Height int
	SHA256        string
}

func validRecipe(recipe Recipe) bool {
	return recipe.MaxWidth > 0 && recipe.MaxWidth <= absoluteEdge &&
		recipe.MaxHeight > 0 && recipe.MaxHeight <= absoluteEdge && recipe.Quality >= 1 && recipe.Quality <= 100
}

// Fit computes exactly the dimensions Transform will return. Source dimensions
// are bounded to 24 megapixels, and recipe edges to 8192, before multiplication.
func Fit(width, height int, recipe Recipe) (Dimensions, error) {
	if !validRecipe(recipe) || width < 1 || height < 1 {
		return Dimensions{}, ErrInvalid
	}
	if width > absolutePixels/height {
		return Dimensions{}, ErrLimit
	}
	if width <= recipe.MaxWidth && height <= recipe.MaxHeight {
		return Dimensions{width, height}, nil
	}
	var w, h int
	if int64(width)*int64(recipe.MaxHeight) > int64(height)*int64(recipe.MaxWidth) {
		w = min(width, recipe.MaxWidth)
		h = max(1, int(int64(height)*int64(w)/int64(width)))
	} else {
		h = min(height, recipe.MaxHeight)
		w = max(1, int(int64(width)*int64(h)/int64(height)))
	}
	return Dimensions{w, h}, nil
}

// Transform snapshots and hashes one bounded encoded source before parsing, so
// config and decode observe the same bytes even if the input reader is mutable.
// Decoding and resizing are synchronous and are not preemptible mid-computation;
// callers must also bound concurrent work. Cancellation is checked before each
// allocation/computation stage and during input/output. An underlying blocking
// Read cannot be interrupted by context; its deadline belongs to the caller.
// Errors return no bytes.
func Transform(ctx context.Context, input io.Reader, source Source, recipe Recipe, limits Limits) (Result, error) {
	var zero Result
	if ctx == nil || input == nil {
		return zero, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !validRecipe(recipe) || limits.MaxInputBytes < 1 || limits.MaxInputBytes > absoluteInputBytes ||
		limits.MaxPixels < 1 || limits.MaxPixels > absolutePixels ||
		limits.MaxOutputBytes < 1 || limits.MaxOutputBytes > absoluteOutputBytes ||
		source.Size < 1 || source.Width < 1 || source.Height < 1 || len(source.SHA256) != 64 ||
		strings.ToLower(source.SHA256) != source.SHA256 {
		return zero, ErrInvalid
	}
	if _, err := hex.DecodeString(source.SHA256); err != nil {
		return zero, ErrInvalid
	}
	if source.Size > limits.MaxInputBytes || source.Width > limits.MaxPixels/source.Height {
		return zero, ErrLimit
	}
	dimensions, err := Fit(source.Width, source.Height, recipe)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	raw := make([]byte, int(source.Size)+1)
	n, readErr := io.ReadFull(contextReader{ctx, input}, raw)
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if int64(n) != source.Size || (readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF)) {
		return zero, ErrSource
	}
	raw = raw[:n]
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != source.SHA256 {
		return zero, ErrSource
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	config, err := jpeg.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return zero, ErrFormat
	}
	if config.Width != source.Width || config.Height != source.Height {
		return zero, ErrSource
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	pixels, err := jpeg.Decode(bytes.NewReader(raw))
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err != nil || pixels.Bounds() != image.Rect(0, 0, source.Width, source.Height) {
		return zero, ErrFormat
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	destination := image.NewRGBA(image.Rect(0, 0, dimensions.Width, dimensions.Height))
	xdraw.ApproxBiLinear.Scale(destination, destination.Bounds(), pixels, pixels.Bounds(), draw.Src, nil)
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	out := limitedOutput{ctx: ctx, limit: limits.MaxOutputBytes}
	if err := jpeg.Encode(&out, destination, &jpeg.Options{Quality: recipe.Quality}); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	encoded := out.buffer.Bytes()
	digest = sha256.Sum256(encoded)
	return Result{JPEG: encoded, Width: dimensions.Width, Height: dimensions.Height, SHA256: hex.EncodeToString(digest[:])}, nil
}

type contextReader struct {
	ctx   context.Context
	input io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(p)
}

type limitedOutput struct {
	ctx    context.Context
	limit  int64
	buffer bytes.Buffer
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > w.limit-int64(w.buffer.Len()) {
		return 0, ErrLimit
	}
	return w.buffer.Write(p)
}
