# JPEG variants

`imagevariant` fits one exactly identified JPEG inside a recipe's width and height without upscaling or cropping. It returns fresh JPEG bytes, their actual dimensions, and their SHA-256 digest. It does not copy EXIF, comments, trailing bytes or other source metadata. Orientation is interpreted as encoded pixels; callers should apply any required orientation before identifying their source.

```go
result, err := imagevariant.Transform(ctx, input, imagevariant.Source{
    SHA256: approvedDigest, Size: approvedSize, Width: approvedWidth, Height: approvedHeight,
}, imagevariant.Recipe{MaxWidth: 320, MaxHeight: 1280, Quality: 82}, imagevariant.Limits{
    MaxInputBytes: 8 << 20, MaxPixels: 1280 * 1280, MaxOutputBytes: 8 << 20,
})
```

All limits are explicit. The package has absolute ceilings of 128 MiB input, 24 megapixels, 32 MiB output, and recipe edges of 8192. It snapshots bounded input before comparing its digest and dimensions, so header inspection and decode see the same bytes. `Fit` computes the exact no-upscale output dimensions without decoding.

JPEG is the only input and output format. Resampling uses `x/image/draw.ApproxBiLinear`, followed by the standard JPEG encoder at the specified quality. This is a lossy transform; it does not promise original quality or encoded-byte stability across different processor implementations. Include `Policy` and every recipe field alongside the source digest in cache identities, and use the returned encoded digest as the byte validator.

Cancellation is checked before computation stages and during input/output. An underlying blocking `io.Reader.Read` is caller-owned and cannot be interrupted by the context. Go's decoder and the scaler are not preemptible mid-computation. Callers must bound concurrent transforms as well as pixels and bytes, and must retain admission until synchronous work returns. The package owns no worker goroutines, background cache, HTTP policy, filesystem paths or authorization. Errors return no partial encoded bytes.
