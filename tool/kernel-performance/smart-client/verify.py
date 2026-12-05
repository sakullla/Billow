"""Check the frozen controls, release identities and observed client outcomes."""
import argparse
import hashlib
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent / "evidence"
DEFAULT_RECORDS = EVIDENCE / "smart-client"


def load(path):
    return json.loads(path.read_text())


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def playback(run, frozen, media_size):
    required = frozen["required"]
    rows = run["results"]
    states = ("cold", "after_8_downloads")
    expected = {(i, state) for i in range(run["rounds"]) for state in states}
    check({(r["round"], r["state"]) for r in rows} == expected, "missing playback state")
    check(len(rows) == required["finishedSessions"], "missing or duplicate playback")
    check(run["mediaSha256"] == frozen["mediaSha256"], "video digest differs")
    receipts = [r for r in run["origin"] if r["path"] == "/watch.mp4"]
    warm = [r for r in run["origin"] if r["path"] == "/warm.mp4"]
    wanted_warm = {f"id={i}-{j}" for i in range(run["rounds"]) for j in range(8)}
    check(len(warm) == len(wanted_warm) and {r["query"] for r in warm} == wanted_warm,
          "missing or duplicated training download")
    check(all(r["bytes"] == media_size for r in warm), "incomplete training payload")
    summary = []
    for row in rows:
        check(row["outcome"] == "ended", "session did not finish")
        check(row["playedSeconds"] >= required["minimumPlayedSeconds"], "premature end")
        check(row["decodedFrames"] >= required["minimumDecodedFramesPerSession"], "frame count")
        key = f"id={row['round']}-{row['state']}"
        origins = [r for r in receipts if r["query"] == key and r["bytes"] > 0]
        ranges = sorted(((r["range"] or [0])[0], r["bytes"]) for r in origins)
        delivered = 0
        for offset, length in ranges:
            check(offset <= delivered, f"missing media range for {key}")
            delivered = max(delivered, offset + length)
        check(delivered == media_size, f"incomplete media reception for {key}")
        leaves = sorted({r["exit"] for r in origins})
        if run["policy"] == "smart" and row["state"] == "after_8_downloads":
            check(row["stallMs"] < required["learnedMaxStallMsToImproveBeyondUrlTestVariation"],
                  "learned stall exceeds frozen improvement boundary")
        summary.append([row["round"], row["state"], leaves, round(row["startupMs"], 2),
                        round(row["stallMs"], 2)])
    return {"roundStateLeavesStartupMsStallMs": summary}


def soak(run, frozen):
    expected = frozen["expected"]
    workload = run["workload"]
    check(run["receipts"] == workload["expected"] == expected["successfulRequests"],
          "missing destination receipt")
    check(sum(run["receiptsByExit"].values()) == run["receipts"], "inconsistent exit counts")
    check(run["duplicateIds"] == expected["duplicates"] and not run["failures"],
          "duplicate receipt or failed transaction")
    samples = run["samples"]
    phases = ["ready", "idle"] + ["active", "quiet"] * workload["cycles"] + ["end"]
    check([s["phase"] for s in samples] == phases, "incomplete sampling")
    quiet = [s["rssBytes"] for s in samples if s["phase"] == "quiet"]
    return {
        "elapsedSeconds": samples[-1]["elapsed"], "processCpuSeconds": samples[-1]["cpuSecs"],
        "sampledPeakRssBytes": max(s["rssBytes"] for s in samples),
        "lastFiveQuietRssBytes": quiet[-5:], "endStateBytes": samples[-1]["stateBytes"],
        "endStateFiles": samples[-1]["stateFiles"], "healthProbes": len(run["healthProbeTimes"]),
        "receiptsByExit": run["receiptsByExit"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="candidate smart-baseline JSON or build catalog")
    parser.add_argument("--records", type=Path, default=DEFAULT_RECORDS)
    parser.add_argument("--candidate-directory", type=Path, help="read macos-playback.json and macos-soak.json here; keep original frozen controls")
    args = parser.parse_args()
    old = load(EVIDENCE / "smart-loopback-baseline.json")["build"]["sha256"]
    build = load(args.candidate)
    new = (build["build"] if "build" in build else build["platforms"]["macos"])["sha256"]
    output = {}
    for name, script in (("playback", "player.py"), ("soak", "soak.py")):
        directory = args.records / name
        frozen = load(directory / "frozen.json")
        check(sha256(HERE / script) == frozen["fixtureSha256"], f"{name} fixture changed")
        if name == "playback":
            check(sha256(directory / "input.mp4") == frozen["mediaSha256"], "archived video changed")
        results = {}
        reference = None
        for key, policy in (("url", "url-test"), ("fixed", "fixed"), ("candidate", "smart")):
            path = directory / ("candidate.json" if key == "candidate" else f"baseline-{key}.json")
            if key == "candidate" and args.candidate_directory:
                path = args.candidate_directory / f"macos-{name}.json"
            if key != "candidate":
                check(sha256(path) == frozen["controls"][key]["sha256"], f"{path} control changed")
            run = load(path)
            check(run["binarySha256"] == (new if key == "candidate" else old), f"{path} binary")
            check(run["policy"] == policy and run["fixtureSha256"] == frozen["fixtureSha256"],
                  f"{path} policy or fixture")
            environment = (run["platform"], run.get("browser"), run.get("workload"))
            if reference is None:
                reference = environment
            check(environment == reference, f"{path} environment or workload")
            if name == "playback":
                results[policy] = playback(run, frozen, (directory / "input.mp4").stat().st_size)
            else:
                results[policy] = soak(run, frozen)
        output[name] = results
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
