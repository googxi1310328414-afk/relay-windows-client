//go:build windows

package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"unsafe"
)

// renderStatusIconPNG draws a crisp 32x32 anti-aliased status badge PNG in memory.
func renderStatusIconPNG(state HealthState) ([]byte, error) {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	var fill, ring color.NRGBA
	switch state {
	case StateHealthy:
		fill = color.NRGBA{R: 22, G: 163, B: 74, A: 255} // Emerald green
		ring = color.NRGBA{R: 134, G: 239, B: 172, A: 255}
	case StateDegraded:
		fill = color.NRGBA{R: 217, G: 119, B: 6, A: 255} // Amber
		ring = color.NRGBA{R: 253, G: 230, B: 138, A: 255}
	default:
		fill = color.NRGBA{R: 71, G: 85, B: 105, A: 255} // Slate gray
		ring = color.NRGBA{R: 148, G: 163, B: 184, A: 255}
	}
	white := color.NRGBA{R: 255, G: 255, B: 255, A: 255}

	cx, cy := float64(size-1)/2.0, float64(size-1)/2.0
	outerR := 14.5
	innerR := 11.8
	glyphR := 5.2

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			d := math.Hypot(dx, dy)
			if d > outerR+0.8 {
				continue
			}
			c := fill
			if d > innerR {
				c = ring
			} else if math.Abs(d-glyphR) < 1.35 && !(dx > 1.5 && math.Abs(dy) < 2.2) {
				// Clean geometric "C" glyph inside the status circle.
				c = white
			}
			// Soft anti-aliased outer edge.
			if d > outerR-0.8 {
				alpha := math.Max(0, math.Min(1, (outerR+0.8-d)/1.6))
				c.A = uint8(float64(c.A) * alpha)
			}
			img.SetNRGBA(x, y, c)
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// createStatusHICON converts an in-memory PNG icon into a Win32 HICON (zero CGO, zero disk files).
func createStatusHICON(state HealthState) (uintptr, error) {
	pngBytes, err := renderStatusIconPNG(state)
	if err != nil {
		return 0, err
	}
	hIcon, _, callErr := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&pngBytes[0])),
		uintptr(len(pngBytes)),
		1,          // fIcon = TRUE
		0x00030000, // dwVer
		32,         // cxDesired
		32,         // cyDesired
		0,          // LR_DEFAULTCOLOR
	)
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconFromResourceEx failed: %v", callErr)
	}
	return hIcon, nil
}
