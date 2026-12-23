package web

import (
	"fmt"
	"html"
	"html/template"
	"math"
	"strconv"
	"strings"

	"github.com/moyaicloud/sneechbot/internal/reporter"
	"github.com/moyaicloud/sneechbot/internal/store"
)

// Charts are rendered server-side as inline SVG: no chart library, no CDN,
// nothing to download. Marks follow fixed specs: columns at most 24px wide
// with a 4px rounded data-end and a square base, hairline solid gridlines,
// a 2px surface gap between stacked segments. Colors come from CSS custom
// properties (series slots), so light and dark mode are chosen in style.css.
// The hover layer lives in app.js and reads the data-tip-* attributes; every
// value is also in the table view rendered next to each chart.

const (
	chartW     = 720.0
	chartH     = 232.0
	padLeft    = 40.0
	padRight   = 8.0
	padTop     = 20.0
	axisBand   = 28.0 // room for x labels, inside the SVG so nothing is clipped
	maxBarW    = 24.0
	dataRadius = 4.0
	segmentGap = 2.0
)

// SeriesOrder fixes which categorical slot each source uses. Color follows
// the source, never its rank, so a quiet source never repaints the others.
var SeriesOrder = []string{"ssh", "fail2ban", "honeypot", "ufw", "web", "mail"}

// niceScale returns a rounded axis maximum and an integer tick step for
// max, using 1, 2, 2.5 and 5 times a power of ten and at most five intervals.
// Small counts get a 0-4 axis so a single event does not fill the plot.
func niceScale(max int) (top, step int) {
	if max <= 4 {
		return 4, 1
	}
	for mag := 1; ; mag *= 10 {
		for _, m := range []int{10, 20, 25, 50} {
			step = m * mag / 10
			if step == 0 || (m == 25 && mag == 1) {
				continue
			}
			if n := (max + step - 1) / step; n <= 5 {
				return n * step, step
			}
		}
	}
}

// tickLabel formats an axis value; one style per axis, chosen by its top.
func tickLabel(v, top int) string {
	if top >= 10000 {
		return strconv.FormatFloat(float64(v)/1000, 'f', -1, 64) + "K"
	}
	return reporter.Commas(v)
}

// columnPath draws a column from the baseline up with a rounded top only.
func columnPath(x, w, yTop, yBase float64, rounded bool) string {
	h := yBase - yTop
	if h <= 0 {
		return ""
	}
	r := 0.0
	if rounded {
		r = math.Min(dataRadius, math.Min(h, w/2))
	}
	return fmt.Sprintf("M%.1f,%.1f V%.1f Q%.1f,%.1f %.1f,%.1f H%.1f Q%.1f,%.1f %.1f,%.1f V%.1f Z",
		x, yBase, yTop+r, x, yTop, x+r, yTop, x+w-r, x+w, yTop, x+w, yTop+r, yBase)
}

type svgBuilder struct{ strings.Builder }

func (b *svgBuilder) f(format string, a ...any) { fmt.Fprintf(&b.Builder, format, a...) }

func (b *svgBuilder) open(label string) {
	b.f(`<svg class="chart" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`, chartW, chartH, html.EscapeString(label))
}

func (b *svgBuilder) grid(top, step int, plotH float64) {
	yBase := padTop + plotH
	for v := 0; v <= top; v += step {
		y := yBase - float64(v)/float64(top)*plotH
		cls := "grid"
		if v == 0 {
			cls = "baseline"
		}
		b.f(`<line class="%s" x1="%.0f" x2="%.0f" y1="%.1f" y2="%.1f"/>`, cls, padLeft, chartW-padRight, y, y)
		b.f(`<text class="tick" x="%.0f" y="%.1f" text-anchor="end" dominant-baseline="middle">%s</text>`,
			padLeft-6, y, tickLabel(v, top))
	}
}

// DailyColumns renders reports per day as a single-series column chart. The
// tallest day carries the only direct label; the axis, tooltip and table view
// carry the rest.
func DailyColumns(days []store.DayCount) template.HTML {
	maxV, maxI := 0, -1
	for i, d := range days {
		if d.Count > maxV {
			maxV, maxI = d.Count, i
		}
	}
	top, step := niceScale(maxV)
	plotW := chartW - padLeft - padRight
	plotH := chartH - padTop - axisBand
	band := plotW / float64(len(days))
	barW := math.Min(maxBarW, band*0.62)
	yBase := padTop + plotH

	var b svgBuilder
	b.open("Reports sent per day, last 30 days")
	b.grid(top, step, plotH)
	for i, d := range days {
		x0 := padLeft + float64(i)*band
		x := x0 + (band-barW)/2
		h := float64(d.Count) / float64(top) * plotH
		label := d.Day.Format("Mon Jan 2")
		b.f(`<g class="mark" tabindex="0" data-tip-head="%s" data-tip-rows="%s">`,
			label, fmt.Sprintf("reports:%d:1", d.Count))
		b.f(`<title>%s: %d reports</title>`, label, d.Count)
		b.f(`<rect class="hit" x="%.1f" y="%.0f" width="%.1f" height="%.1f"/>`, x0, padTop, band, plotH)
		if p := columnPath(x, barW, yBase-h, yBase, true); p != "" {
			b.f(`<path class="s1" d="%s"/>`, p)
		}
		b.f(`</g>`)
		if i == maxI {
			b.f(`<text class="value" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`, x+barW/2, yBase-h-6, reporter.Commas(d.Count))
		}
		if i%5 == 0 || i == len(days)-1 {
			b.f(`<text class="tick" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`,
				x0+band/2, yBase+18, d.Day.Format("Jan 2"))
		}
	}
	b.f(`</svg>`)
	return template.HTML(b.String())
}

// HourlyStacked renders events per hour, stacked by source in fixed order.
func HourlyStacked(hours []store.HourBucket) template.HTML {
	maxV := 0
	for _, h := range hours {
		maxV = max(maxV, h.Total)
	}
	top, step := niceScale(maxV)
	plotW := chartW - padLeft - padRight
	plotH := chartH - padTop - axisBand
	band := plotW / float64(len(hours))
	barW := math.Min(maxBarW, band*0.62)
	yBase := padTop + plotH

	var b svgBuilder
	b.open("Events per hour by source, last 24 hours")
	b.grid(top, step, plotH)
	for i, h := range hours {
		x0 := padLeft + float64(i)*band
		x := x0 + (band-barW)/2
		label := h.Hour.Format("Jan 2 15:04") + " UTC"
		var rows []string
		for slot, src := range SeriesOrder {
			rows = append(rows, fmt.Sprintf("%s:%d:%d", src, h.BySource[src], slot+1))
		}
		b.f(`<g class="mark" tabindex="0" data-tip-head="%s" data-tip-rows="%s">`, label, strings.Join(rows, ";"))
		b.f(`<title>%s: %d events</title>`, label, h.Total)
		b.f(`<rect class="hit" x="%.1f" y="%.0f" width="%.1f" height="%.1f"/>`, x0, padTop, band, plotH)

		// Find the topmost non-empty segment: only it gets the rounded end.
		last := -1
		for slot, src := range SeriesOrder {
			if h.BySource[src] > 0 {
				last = slot
			}
		}
		y := yBase
		for slot, src := range SeriesOrder {
			n := h.BySource[src]
			if n == 0 {
				continue
			}
			segH := float64(n) / float64(top) * plotH
			yTop := y - segH
			bottom := y
			if slot > 0 && y < yBase {
				bottom -= segmentGap // surface gap between touching segments
			}
			if p := columnPath(x, barW, yTop, bottom, slot == last); p != "" {
				b.f(`<path class="s%d" d="%s"/>`, slot+1, p)
			}
			y = yTop
		}
		b.f(`</g>`)
		if i%3 == 0 {
			b.f(`<text class="tick" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`,
				x0+band/2, yBase+18, h.Hour.Format("15:04"))
		}
	}
	b.f(`</svg>`)
	return template.HTML(b.String())
}
