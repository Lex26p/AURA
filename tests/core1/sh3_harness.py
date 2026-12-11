"""External public CLI calls with isolated, optional producer-only fault injection."""
import json
import os
from pathlib import Path
import shutil
import subprocess

from sh2_products import ROOT


def cli(command_args,*,expected=None,hooks=None):
    env={**os.environ,"LC_ALL":"C","LANG":"C","PYTHONHASHSEED":"11","PYTHONDONTWRITEBYTECODE":"1"}
    for key in ("AURA_SH2_COMPONENT","SH3_TEST_ROOT","SH3_TEST_MODE","SH3_TEST_EVENTS","PYTHONPATH","PYTHONOPTIMIZE"):
        env.pop(key,None)
    if hooks:
        directory,mode=hooks
        directory=Path(directory)
        directory.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(Path(__file__).with_name("sh3_test_hook.py"),directory/"sitecustomize.py")
        log=directory/"events.jsonl"
        log.write_text("")
        env.update(PYTHONPATH=str(directory),SH3_TEST_ROOT=str(ROOT),SH3_TEST_MODE=mode,SH3_TEST_EVENTS=str(log))
    run=subprocess.run(["sh",ROOT/"aura",*command_args],env=env,cwd=ROOT,capture_output=True,timeout=600)
    assert not run.stderr and run.stdout,(command_args,run.stderr[-2000:],run.stdout[:1000])
    report=json.loads(run.stdout)
    assert run.returncode==int(expected is not None),(command_args,run.returncode,report)
    if expected:
        assert report["status"]=="Rejected" and report["diagnostics"][0]["code"]==expected,(expected,report)
    else:
        assert report["status"]=="Accepted",report
    if hooks:
        assert any(e=={"event":"armed","mode":mode} for e in events(directory))
    return report


def events(directory):
    return [json.loads(line) for line in (directory/"events.jsonl").read_text().splitlines()]
