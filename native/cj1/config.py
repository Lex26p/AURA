"""Versioned UIntToken options for the existing bounded Core0 command."""
import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys

from w7 import cli
from .decoder import configured_decoder
from .qualified import ProviderError


class _Options(argparse.ArgumentParser):
    def error(self, message):
        raise ProviderError("InvalidConfiguration", message)


def run(argv):
    parser = _Options(add_help=False, allow_abbrev=False)
    parser.add_argument("--cj1-implementation", default="bootstrap", metavar="bootstrap|native|compare")
    parser.add_argument("--cj1-config-version", default="1", metavar="1")
    parser.add_argument("--cj1-log", type=Path, metavar="JSONL")
    if "-h" in argv or "--help" in argv:
        print(parser.format_help())
        sys.argv[1:] = ["--help"]
        cli.arguments()
    seen = set()
    for arg in argv:
        name = arg.partition("=")[0]
        if name.startswith("--cj1-"):
            if name in seen:
                raise ProviderError("InvalidConfiguration", f"repeated option {name}")
            seen.add(name)
    options, base = parser.parse_known_args(argv)
    if options.cj1_config_version != "1" or options.cj1_implementation not in ("bootstrap", "native", "compare"):
        raise ProviderError("InvalidConfiguration", "expected version 1 and bootstrap, native or compare")
    if options.cj1_log is not None and options.cj1_implementation != "compare":
        raise ProviderError("InvalidConfiguration", "--cj1-log requires compare")
    if any(arg.startswith("--cj1-") for arg in base):
        raise ProviderError("InvalidConfiguration", "unknown CJ1 option")
    sys.argv[1:] = base
    command = cli.arguments()
    log = options.cj1_log
    if options.cj1_implementation == "compare":
        log = log or Path(str(command.output) + ".cj1.jsonl")
        path = log.resolve()
        output = command.output.resolve()
        reserved = {command.source.resolve(), output, Path(str(output) + ".manifest.json"),
                    Path(str(output) + ".w7.json")}
        if command.store:
            reserved.add(command.store.resolve())
        if path in reserved or path.is_relative_to(Path(str(output) + ".build")):
            raise ProviderError("InvalidConfiguration", "comparison log overlaps compiler input or output")
        if options.cj1_log is None:
            try:
                log.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ProviderError("InvalidConfiguration", f"comparison log directory: {exc}") from exc
    with configured_decoder(options.cj1_implementation, log_path=log) as route:
        # Run the original CLI worker, including its diagnostics and independent validation.
        sys.argv.insert(1, "--worker")
        with redirect_stdout(StringIO()) as out:
            rc = cli.main()
        report = json.loads(out.getvalue())
        report["cj1Provider"] = route.summary()
        if log is not None:
            report["cj1Provider"]["comparisonLog"] = str(log)
    print(json.dumps(report, ensure_ascii=False))
    return rc


def checked(action):
    try:
        return action()
    except (ProviderError, cli.Issue) as error:
        status = "Rejected" if error.code == "InvalidConfiguration" else "Unknown"
        print(json.dumps({"status": status, "code": error.code, "detail": str(error)}, ensure_ascii=False))
        return 1 if status == "Rejected" else 2


def worker():
    return checked(lambda: run(sys.argv[1:]))


def bounded():
    entry = "from native.cj1.config import worker; raise SystemExit(worker())"
    rc, data = cli.bounded([sys.executable, "-B", "-c", entry, *sys.argv[1:]])
    if not data and rc == 2:
        return rc  # argparse already wrote its diagnostic to stderr.
    if not data or rc not in (0, 1, 2):
        raise cli.Issue("WorkerUnavailable", rc, "Unknown")
    sys.stdout.buffer.write(data)
    return rc


if __name__ == "__main__":
    raise SystemExit(checked(bounded))
