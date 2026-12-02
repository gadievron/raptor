"""Framework version uses existing dirt observations without index-refresh describe."""
import hashlib
import os
from pathlib import Path

import pytest
from core.run import provenance
from core.testing.gitrepo import git_run,init_scratch_repo

@pytest.mark.parametrize('porcelain,expected',[
    ('','3.1.0'),(' M a.py','3.1.0-local'),('?? new.py','3.1.0'),
    (' M a.py\n?? new.py','3.1.0-local'),(None,None),
])
def test_version_suffix_reuses_observed_tracked_dirt(monkeypatch,porcelain,expected):
    calls=[]
    def git(repo,*args,**kwargs):
        calls.append(args)
        assert not any(arg.startswith('--dirty') for arg in args)
        if args==('rev-parse','HEAD'):return 'a'*40
        if args==('status','--porcelain'):return porcelain
        if args==('diff','--no-ext-diff','HEAD'):return 'owned tracked diff' if porcelain and any(not line.startswith('??') for line in porcelain.splitlines()) else ''
        if args==('describe','--tags','--always'):return 'v3.1.0'
        raise AssertionError('unexpected provenance Git invocation')
    monkeypatch.setattr(provenance,'_git',git)
    observed=provenance.source_control_snapshot(Path('/owned/fixture'))
    assert observed['version']==expected
    assert observed['dirty']==(bool(porcelain) if porcelain is not None else None)
    assert calls.count(('status','--porcelain'))==1
    assert calls.count(('diff','--no-ext-diff','HEAD'))==(1 if porcelain else 0)
    assert calls.count(('describe','--tags','--always'))==(0 if porcelain is None else 1)


def test_describe_unavailable_never_substitutes_release_or_local_suffix(monkeypatch):
    def git(repo,*args,**kwargs):
        if args==('rev-parse','HEAD'):return 'b'*40
        if args==('status','--porcelain'):return ' M a.py'
        if args==('diff','--no-ext-diff','HEAD'):return 'owned diff'
        assert args==('describe','--tags','--always')
        return None
    monkeypatch.setattr(provenance,'_git',git)
    result=provenance.source_control_snapshot(Path('/owned/fixture'))
    assert result['dirty'] is True and result['version'] is None


def index_snapshot(repo):
    path=repo/'.git/index';before=path.stat();data=path.read_bytes();after=path.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)
    return (before.st_dev,before.st_ino,len(data),hashlib.sha256(data).hexdigest())

@pytest.mark.parametrize('kind',['clean_stat_touched','tracked_dirty','untracked_only'])
def test_real_owned_stat_cache_mismatch_keeps_index_inode_and_bytes(tmp_path,monkeypatch,kind):
    repo=init_scratch_repo(tmp_path)
    tracked=repo/'a.txt';tracked.write_text('owned immutable baseline\n')
    git_run(repo,'add','a.txt');git_run(repo,'commit','-qm','owned provenance fixture')
    git_run(repo,'tag','v3.1.0')
    # Force the problematic repository policy; per-command false must win.
    git_run(repo,'config','diff.autoRefreshIndex','true')
    if kind=='tracked_dirty':tracked.write_text('owned tracked alteration\n')
    if kind=='untracked_only':(repo/'new.txt').write_text('owned untracked addition\n')
    # Stale stat cache is the causal precondition missed by warm idle probes.
    # Only this tiny owned fixture is touched; the real checkout is never used.
    st=tracked.stat();os.utime(tracked,ns=(st.st_atime_ns,st.st_mtime_ns+2_000_000_000))
    expected_diff=git_run(repo,'-c','diff.autoRefreshIndex=false','diff','--no-ext-diff','HEAD')
    before_files={path.name:path.read_bytes() for path in repo.iterdir() if path.is_file()}
    before=index_snapshot(repo)
    monkeypatch.setenv('GIT_OPTIONAL_LOCKS','0')
    result=provenance.source_control_snapshot(repo)
    assert index_snapshot(repo)==before
    assert {path.name:path.read_bytes() for path in repo.iterdir() if path.is_file()}==before_files
    assert result['version']==('3.1.0-local' if kind=='tracked_dirty' else '3.1.0')
    assert result['dirty']==(kind!='clean_stat_touched')
    assert result['diff_sha256']==(hashlib.sha256(expected_diff.encode('utf-8','replace')).hexdigest() if expected_diff else None)
    assert git_run(repo,'config','diff.autoRefreshIndex')=='true'  # Observer never rewrites operator config.
    if kind=='tracked_dirty':assert result['dirty_reason']=='tracked_only' and result['diff_sha256']
    if kind=='untracked_only':assert result['dirty_reason']=='untracked_only' and result['diff_sha256'] is None
