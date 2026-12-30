# summary.py: today's code (base) and variant 8 side by side: mean (lowest-highest) xRUNS
import glob, json, os, re, statistics as st

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results', 'variant8')

def show(values, digits):
    if not values:
        return '-'
    return f'{st.mean(values):.{digits}f} ({min(values):.{digits}f}-{max(values):.{digits}f}) x{len(values)}'

def runs(code, flows, link):
    return [os.path.dirname(f) for f in sorted(glob.glob(f'{RESULTS}/{code}/{flows}-{link}-*/result.json'))]

def rates(run):
    return {m['proto']: m['mbps'] for m in json.load(open(run + '/result.json'))['measurements']}

def share(run):
    r = rates(run)
    return 100 * r['qotp'] / sum(r.values())

def speed(run):
    return rates(run)['qotp']

def drops(run, after=0):
    times = [float(t) for t in re.findall(r'^DROP ([\d.]+) ', open(run + '/emu.log').read(), re.M)]
    return sum(t > after for t in times)

def delivered(run, seconds):
    samples = json.load(open(run + '/result.json'))['samples']
    return max(s['cum_bytes'] for s in samples if s['t_seconds'] <= seconds) / 1e6

def tolerated(run):
    return 100 * max(float(x) for x in re.findall(r'tolerated=([\d.]+)', open(run + '/client.log').read()))

def table(title, flows, links, measure, digits=0):
    rows = []
    for link in links.split():
        base, var8 = ([measure(r) for r in runs(code, flows, link)] for code in ('base', 'var8'))
        if base or var8:
            rows.append(f'  {link:6}{show(base, digits):22}{show(var8, digits)}')
    if rows:
        print(f'\n{title}\n  {"link":6}{"base":22}variant 8', *rows, sep='\n')

table("QOTP's share next to TCP and QUIC, % (33 is fair)", 'all', 'a b c g h i lb xb fa f fq ff oa od', share)
table("QOTP's share next to TCP, % (50 is fair)", 'tcp', 'od', share)
table("QOTP's share next to QUIC, % (50 is fair)", 'quic', 'od', share)
table('Alone on the policer: Mbit/s', 'alone', 'od', speed)
table('Alone on the policer: packets lost in 40 s', 'alone', 'od', drops)
table('Alone on the policer: packets lost after the first 5 s', 'alone', 'od', lambda r: drops(r, 6))
table('Alone on the policer: highest loss rate taken for random, %', 'alone', 'od', tolerated, 1)
table('Alone with random loss: Mbit/s', 'alone', 'e pc o pd xs xl xm', speed)
table('Alone, start of a transfer: MB after 2 s', 'alone', 'a b c f fa ff g h i lb', lambda r: delivered(r, 2))
table('Alone, start of a transfer: MB after 10 s', 'alone', 'a b c f fa ff g h i lb', lambda r: delivered(r, 10))

logs = [open(f).read() for f in glob.glob(f'{RESULTS}/*/*/emu.log')]
slow = sum(int(n) for log in logs for n in re.findall(r'KERNELDROP if\d (\d+)', log))
print(f'\n{len(logs)} runs; packets lost because the emulator was too slow: {slow} (must be 0, or the machine was too busy)')
