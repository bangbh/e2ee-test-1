#!/usr/bin/env python3
"""Summarize independent SafeMeet device benchmark runs without pooling runs."""
import argparse, collections, csv, glob, json, statistics, pathlib
p=argparse.ArgumentParser()
p.add_argument('csv_files',nargs='+',help='Paths or patterns for at least two run CSV files')
p.add_argument('--output',default='summary_by_run.csv')
a=p.parse_args()
files=sorted(set(x for patt in a.csv_files for x in glob.glob(patt)))
if not files: p.error('No CSV input files matched')
records=[]
for fn in files:
    by_op=collections.defaultdict(list)
    with open(fn,encoding='utf-8',newline='') as f:
        for row in csv.DictReader(f):
            by_op[row['operation']].append(float(row['sample_us']))
    for op,v in by_op.items():
        if not v:continue
        v.sort()
        q=lambda perc:v[round((len(v)-1)*perc)]
        records.append({'run':pathlib.Path(fn).name,'operation':op,'n':len(v),
            'median_us':q(.5),'p95_us':q(.95),'p99_us':q(.99)})
with open(a.output,'w',encoding='utf-8',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['run','operation','n','median_us','p95_us','p99_us']);w.writeheader();w.writerows(records)
print('Wrote:',a.output)
for op in sorted(set(r['operation'] for r in records)):
    vals=[r['median_us'] for r in records if r['operation']==op]
    print(f'{op}: runs={len(vals)} median_of_run_medians_us={statistics.median(vals):.3f} range=[{min(vals):.3f},{max(vals):.3f}]')
