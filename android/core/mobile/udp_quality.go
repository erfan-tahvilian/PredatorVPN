// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"errors"
	"math"
)

// RTT samples are matched UDP echoes; nil marks a trial without a valid echo.
type udpEchoQuality struct {
	Sent, Received        int
	TimeoutPercent        float64
	RTTMs, RTTVariationMs *float64
}

func summarizeUDPEcho(samples []*float64) (udpEchoQuality, error) {
	if len(samples) == 0 || len(samples) > 10000 {
		return udpEchoQuality{}, errors.New("Invalid UDP echo samples")
	}
	r := udpEchoQuality{Sent: len(samples)}
	sum, variation := 0.0, 0.0
	pairs := 0
	for i, v := range samples {
		if v == nil {
			continue
		}
		if math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
			return udpEchoQuality{}, errors.New("Invalid UDP echo sample")
		}
		r.Received++
		sum += *v
		if i > 0 && samples[i-1] != nil {
			variation += math.Abs(*v - *samples[i-1])
			pairs++
		}
	}
	r.TimeoutPercent = float64(r.Sent-r.Received) * 100 / float64(r.Sent)
	if r.Received > 0 {
		v := sum / float64(r.Received)
		r.RTTMs = &v
	}
	if pairs > 0 {
		v := variation / float64(pairs)
		r.RTTVariationMs = &v
	}
	return r, nil
}
