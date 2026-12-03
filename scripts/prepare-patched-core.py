"""Prepare an immutable fork tag for upstream master + the fork owner's open, ready PRs."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

UPSTREAM = 'herdrdev/herdr-core'
FORK = 'chanyang721/herdr-core'


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def api(path, *options):
    return json.loads(run('gh', 'api', *options, path))


def sha(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{40}', value):
        raise ValueError('invalid commit ID')
    return value


def main():
    if os.environ.get('GITHUB_REPOSITORY') != FORK or os.environ.get('GITHUB_REF') != 'refs/heads/master':
        raise SystemExit('run on the fork default branch')
    control = run('git', 'rev-parse', 'HEAD')
    base = sha(api(f'repos/{UPSTREAM}/commits/master')['sha'])
    pages = api(f'repos/{UPSTREAM}/pulls?state=open&base=master&per_page=100', '--paginate', '--slurp')
    requests = sorted((int(pr['number']), sha(pr['head']['sha'])) for page in pages for pr in page
                      if pr['user']['login'] == FORK.split('/')[0] and not pr['draft']
                      and (pr['head'].get('repo') or {}).get('full_name') == FORK)
    upstream = f'https://github.com/{UPSTREAM}.git'
    run('git', 'fetch', '--no-tags', upstream, base)
    run('git', 'checkout', '--detach', base)
    for number, head in requests:
        run('git', 'fetch', '--no-tags', upstream, f'refs/pull/{number}/head')
        if run('git', 'rev-parse', 'FETCH_HEAD') != head:
            raise RuntimeError(f'PR {number} changed during preparation')
        run('git', 'merge', '--no-edit', '--no-ff', head)
    # Candidate code gets no say in which workflows run under the fork's credentials.
    run('git', 'restore', '--source', control, '--staged', '--worktree', '--', '.github/workflows')
    # Publish a single commit on the trusted fork tree. Its workflows are byte-identical
    # to its first parent's, and its source parents remain independently verifiable.
    tree = run('git', 'write-tree')
    parents = [arg for head in [control, base, *(s for _, s in requests)] for arg in ('-p', head)]
    candidate = run('git', 'commit-tree', tree, *parents, '-m', 'build(fork): integrate upstream and ready patches')
    run('git', 'diff', '--exit-code', control, candidate, '--', '.github/workflows')
    signature = control + '\n' + base + '\n' + ''.join(f'{n} {s}\n' for n, s in requests)
    digest = hashlib.sha256(signature.encode('ascii')).hexdigest()
    tag = f'core-sync-{digest}'
    existing = run('git', 'ls-remote', '--refs', 'origin', f'refs/tags/{tag}')
    if existing:
        run('git', 'fetch', '--no-tags', 'origin', f'refs/tags/{tag}')
        # Author dates can differ between runs. Only reuse the same tree and parents' history.
        if run('git', 'rev-parse', 'FETCH_HEAD^{tree}') != tree:
            raise RuntimeError('tag already names a different tree')
        for head in [base, *(s for _, s in requests)]:
            run('git', 'merge-base', '--is-ancestor', head, 'FETCH_HEAD')
    else:
        run('git', 'push', 'origin', f'{candidate}:refs/tags/{tag}')
    with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8') as out:
        print(f'tag={tag}', file=out)


if __name__ == '__main__':
    main()
