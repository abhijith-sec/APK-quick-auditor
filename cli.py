import argparse
import json
import sys

from auditor import ORDER, audit

parser = argparse.ArgumentParser(description="Audit an APK.")
parser.add_argument("apk")
parser.add_argument("--fail-on", choices=list(ORDER), help="exit 1 at this severity or worse")
args = parser.parse_args()

report = audit(args.apk)
print(json.dumps(report, indent=2))
if args.fail_on and any(ORDER[f["severity"]] <= ORDER[args.fail_on] for f in report["findings"]):
    sys.exit(1)
