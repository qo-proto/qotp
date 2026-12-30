# jobs.py open|full: the measurements, one per line for one.sh. The two codes stand next to each other, so they run side by side.
import sys

SHARED = 'a b c g h i lb xb fa f fq ff oa od'.split()
LOSSY = 'e pc o pd xs xl xm'.split()
START = 'a b c f fa ff g h i lb'.split()

def both(flows, link, run, seconds):
    for code in ('base', 'var8'):
        print(code, flows, link, run, seconds)

for run in range(1, 7):
    for link in ('f', 'xb'):
        both('all', link, run, 60)
if sys.argv[1] == 'full':
    for run in range(1, 7):
        both('alone', 'od', run, 40)
        for flows in ('tcp', 'quic'):
            both(flows, 'od', run, 60)
        for link in SHARED:
            if link not in ('f', 'xb'):
                both('all', link, run, 60)
    for run in range(1, 4):
        for link in LOSSY:
            both('alone', link, run, 30)
        for link in START:
            both('alone', link, run, 12)
