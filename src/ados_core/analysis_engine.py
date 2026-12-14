"""Read-only measurements. Thresholds are heuristics, not causal diagnosis."""
import math, statistics
from collections import deque


def valid(v):
    return type(v) in (int,float) and math.isfinite(v)


def frame_stats(frames):
    if not frames or any(not valid(x) or x <= 0 for x in frames):
        raise ValueError('Invalid frames')
    ordered=sorted(frames)
    n=len(ordered)
    median=statistics.median(ordered)
    threshold=max(50,median*3)
    def percentile(p):
        return round(ordered[math.ceil(n*p)-1],2)
    return {'p95_ms':percentile(.95),'p99_ms':percentile(.99) if n>=100 else None,
            'median_ms':round(median,2),'frames_over_50ms':sum(v>=50 for v in frames),
            'frames_over_2x_median':sum(v>=median*2 for v in frames),
            'frames_over_3x_median':sum(v>=median*3 for v in frames),
            'spike_threshold_ms':round(threshold,2),'spike_count':sum(v>=threshold for v in frames),
            'spike_pct':round(100*sum(v>=threshold for v in frames)/n,2)}


def compare_sessions(sessions):
    """Most recent two completed records for the same application. No causal claim."""
    valid_rows=[s for s in sessions if s.get('ended') and isinstance(s.get('summary'),dict) and valid(s['summary'].get('average_fps')) and s['summary']['average_fps']>0]
    if not valid_rows: return None
    newest=valid_rows[0]
    older=next((s for s in valid_rows[1:] if s['target'].casefold()==newest['target'].casefold()),None)
    if older is None: return None
    a,b=older['summary'],newest['summary']
    def change(key):
        x,y=a.get(key),b.get(key)
        return round((y/x-1)*100,2) if valid(x) and x>0 and valid(y) else None
    return {'target':newest['target'],'old_started':older['started'],'new_started':newest['started'],
            'old_fps':a['average_fps'],'new_fps':b['average_fps'],'fps_change_pct':change('average_fps'),
            'low_change_pct':change('low_1'),'p99_change_pct':change('p99_ms')}


class DiskWatch:
    def __init__(self):
        self.rows=deque(maxlen=6)
    def update(self, env):
        stamp=env.get('updated_at')
        if not env.get('available') or env.get('stale') or env.get('paused') or not valid(stamp):
            self.rows.clear(); return []
        if self.rows and (stamp<self.rows[-1][0] or stamp-self.rows[-1][0]>90): self.rows.clear()
        if not self.rows or stamp!=self.rows[-1][0]:
            self.rows.append((stamp,{r['name']:r for r in env.get('data',[]) if isinstance(r,dict) and isinstance(r.get('name'),str)}))
        result=[]
        for name in self.rows[-1][1]:
            observed=[r[name] for _,r in self.rows if name in r]
            def high(r):
                return valid(r.get('active_pct')) and r['active_pct']>=90 and any(valid(r.get(k)) and r[k]>=20 for k in ('read_latency_ms','write_latency_ms'))
            consecutive=0
            for _, snapshot in reversed(self.rows):
                r=snapshot.get(name)
                if r is None or not high(r): break
                consecutive+=1
            result.append({'name':name,'samples':len(observed),'consecutive_high':consecutive,'pressure_hint':consecutive>=3})
        return result
