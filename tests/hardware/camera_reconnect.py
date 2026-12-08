#!/usr/bin/env python3
"""Check two consecutive MJPEG subscriptions to one enrolled Wendy Lite camera."""
import argparse
import contextlib
import re
import subprocess
import sys

FRAME_COUNT = 6


def capture(device, channel, timeout):
    command = ["wendy", "device", "camera", "view", "--non-interactive", "--stdout",
               "--device", device, "--id", str(channel)]
    decoder = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-xerror",
               "-probesize", "32", "-analyzeduration", "0", "-f", "mjpeg",
               "-i", "pipe:0", "-map", "0:v:0", "-frames:v", str(FRAME_COUNT),
               "-f", "framehash", "-hash", "sha256", "pipe:1"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as source:
        try:
            result = subprocess.run(decoder, stdin=source.stdout, capture_output=True,
                                    timeout=timeout, text=True)
            if result.returncode:
                raise ValueError(result.stderr.strip() or f"decoder exited {result.returncode}")
        finally:
            source.stdout.close()
            if source.poll() is None:
                source.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    source.wait(timeout=3)
                if source.poll() is None:
                    source.kill()
    hashes = []
    for line in result.stdout.splitlines():
        if line.startswith("0,"):
            digest = line.rsplit(",", 1)[-1].strip()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                hashes.append(digest)
    if len(hashes) != FRAME_COUNT or len(set(hashes)) < 2:
        raise ValueError(f"decoded {len(hashes)} frames with {len(set(hashes))} distinct images")
    return set(hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True, help="exact Wendy Lite LAN or mesh selector")
    parser.add_argument("--channel", type=int, required=True, help="published MJPEG channel ID")
    parser.add_argument("--timeout", type=float, default=30, help="seconds per session (default 30)")
    args = parser.parse_args()
    if args.timeout <= 0 or args.channel < 0:
        parser.error("timeout must be positive and channel must be nonnegative")
    previous = set()
    for index in (1, 2):
        try:
            images = capture(args.device, args.channel, args.timeout)
            if not images.difference(previous):
                raise ValueError("second subscription repeated the first set of images")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"FAIL session {index}: {exc}", file=sys.stderr)
            return 1
        print(f"PASS session {index}: {FRAME_COUNT} decoded frames, {len(images)} distinct images",
              flush=True)
        previous = images
    return 0


if __name__ == "__main__":
    sys.exit(main())
