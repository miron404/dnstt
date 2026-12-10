package dnstt_client

import "time"

const probeCredit = 4

// A small, separately accounted excess budget. It never grants base
// tokens or bypasses the DNS admission window. No successive trial
// while the previous trial still has unresolved extra requests.
type rateProbe struct {
	enabled,active,cancelled bool
	id uint64
	started,nextExtra,cooldown,lastGood,lastLoss time.Time
	sent,completed,normalDuring,good int
}

func (p *rateProbe) canExtra(now time.Time,rate float64) bool {
	if !p.enabled || rate>=autoMaxQPS || now.Before(p.cooldown) {
		return false
	}
	if p.active {
		return !p.cancelled && p.sent<probeCredit && now.Sub(p.started)<2*time.Second && !now.Before(p.nextExtra)
	}
	return p.good>=8 && !p.lastGood.IsZero() && now.Sub(p.lastGood)<=time.Second &&
		(p.lastLoss.IsZero() || now.Sub(p.lastLoss)>=time.Second)
}

// Called only after token exhaustion, window admission and successful
// reservation. Extra sends are spaced by 2/R (up to 50% above base).
func (p *rateProbe) startExtra(now time.Time,rate float64) uint64 {
	if !p.active {
		p.id++
		p.active=true
		p.cancelled=false
		p.started=now
		p.sent,p.completed,p.normalDuring=0,0,0
	}
	p.sent++
	p.nextExtra=now.Add(time.Duration(2*float64(time.Second)/rate))
	return p.id
}

func (p *rateProbe) observe(now,sent time.Time,id uint64,current,usable bool) {
	if id!=0 && p.active && id==p.id && p.completed<p.sent {
		p.completed++
		if !usable {
			p.cancelled=true
		}
	}
	if !current {
		return
	}
	if !usable {
		p.lastLoss=now
		p.good=0
		if p.active {
			p.cancelled=true
		}
		return
	}
	if id==0 {
		p.good=min(p.good+1,8)
		p.lastGood=now
		if p.active && !sent.Before(p.started) {
			p.normalDuring++
		}
	}
}

func (p *rateProbe) rateChanged() {
	p.good=0
	p.lastGood=time.Time{}
	if p.active {
		p.cancelled=true
	}
}
