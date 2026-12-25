"""Produce a local, byte-exact bundle, with independent visual-lab and code inventories."""
from pathlib import Path
import sys
from corpus import DATA, SPLITS, digest, lines, read, require, save
from gate import OUT, fingerprint
from harvest import check


def inventory(base, paths):
    return ''.join(f'{digest(p.read_bytes())}  {p.relative_to(base)}\n' for p in sorted(paths))


def enforce(path, text, write):
    if write:
        path.write_text(text)
    require(path.read_text()==text,'inventory mismatch '+path.name)


def seal(write):
    check()
    require(fingerprint()==read(OUT/'protocol.json')['artifacts'],'changed binary')
    for filename,sha in read(OUT/'protocol.json')['input'].items():
        require(digest((DATA/filename).read_bytes())==sha,'input changed after fit')
    require(read(OUT/'metrics.json')['synthetic_overlap']==read(DATA/'qa.json')['joint_overlap'],'inconsistent overlaps')
    for src in read(DATA/'manifest.json')['sources']:
        if 'revision' in src:
            require(src['revision'] in src['url'] and src['license_sha256'] and src['revision'] in src['license_url'],'license drift')
    require(digest(Path(__file__).with_name('named.py').read_bytes())==(
        DATA/'named-plan.txt').read_text().splitlines()[1].split()[0],'changed named-only plan')
    forms=DATA/'forms'
    enforce(forms/'SHA256SUMS',inventory(forms,[forms/'pages.json',*forms.glob('*.pdf')]),write)
    scripts=Path(__file__).parent
    sources=[p for p in scripts.iterdir() if p.suffix in ('.toml','.py','.sh','.lock')]
    enforce(DATA/'tools.sha256',inventory(scripts,sources),write)
    files=[p for p in DATA.rglob('*') if p.is_file() and p!=DATA/'SHA256SUMS']
    require(all(not x.is_symlink() for x in files),'symlink')
    require(sum(x.stat().st_size for x in files)<499_000_000,'too large')
    enforce(DATA/'SHA256SUMS',inventory(DATA,files),write)
    print(len(files),'files checked')
    for p in [DATA/(s+'.jsonl') for s in SPLITS]+[DATA/'SHA256SUMS']:
        print(p.name,digest(p.read_bytes())[:16])


if __name__=='__main__':
    require(sys.argv[1:] in (['--seal'],['--check']),'use --seal or --check')
    seal(sys.argv[1]=='--seal')

