"""Exercise release shell steps with mocked GitHub/Git; never publish anything."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
NIGHTLY = 'nightly-20261221T095359'


def step(workflow, name):
    lines = (ROOT / '.github/workflows' / workflow).read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == '- name: ' + name)
    start = next(i for i in range(start, len(lines)) if lines[i].strip() == 'run: |') + 1
    end = start
    while end < len(lines) and (not lines[end].strip() or lines[end].startswith('          ')):
        end += 1
    return textwrap.dedent('\n'.join(lines[start:end]))


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        bin_dir = self.path / 'bin'
        bin_dir.mkdir()
        for name, script in {
            'date': '''#!/bin/bash
[[ "$*" == "-u +%Y%m%dT%H%M%S" ]] || exit 1
if [[ -f "$RUNNER_TEMP/slept" ]]; then
  echo "${NEXT_STAMP:-$STAMP}"
else
  echo "$STAMP"
fi
''',
            'sleep': '''#!/bin/bash
printf 'sleep %s\\n' "$*" >> "$CALLS"
touch "$RUNNER_TEMP/slept"
''',
            'gh': '''#!/bin/bash
printf 'gh %s\\n' "$*" >> "$CALLS"
if [[ "$1" == api && "$2" == */git/refs ]]; then
  if [[ -n "$REF_ERROR" ]]; then
    echo "$REF_ERROR"
    exit 1
  fi
  # A successful create reserves this name, even if the upload fails.
  if ! mkdir "$RUNNER_TEMP/${4##*/}" 2>/dev/null; then
    echo '{"message":"Reference already exists"}'
    exit 1
  fi
elif [[ "$1" == api ]]; then
  cat "$FIXTURE"
else
  exit "${GH_EXIT:-0}"
fi
''',
            'git': '''#!/bin/bash
printf 'git %s\\n' "$*" >> "$CALLS"
if [[ "$1" == rev-parse ]]; then echo 0123456789012345678901234567890123456789; fi
''',
        }.items():
            p = bin_dir / name
            p.write_text(script)
            p.chmod(0o755)
        self.env = dict(os.environ, PATH=str(bin_dir) + ':' + os.environ['PATH'],
                        CALLS=str(self.path / 'calls'), FIXTURE=str(self.path / 'release.json'),
                        RUNNER_TEMP=str(self.path), GITHUB_REPOSITORY='example/repo',
                        STAMP='20261221T095359', GITHUB_SHA='abc123',
                        GITHUB_STEP_SUMMARY=str(self.path / 'summary'), VERSION='v0.16.1',
                        NIGHTLY_TAG=NIGHTLY)
        (self.path / 'release.json').write_text(json.dumps({
            'tag_name': NIGHTLY, 'draft': False, 'prerelease': True,
            'published_at': '2026-12-21T09:54:10Z', 'target_commitish': 'main'}))
        (self.path / 'catalog.json').write_text(json.dumps({'binaries': [{'name': 'p4', 'companion': True}]}))
        for name in ['p4', 'p4_companion']:
            folder = self.path / ('wendy_mcu_' + name)
            folder.mkdir()
            (folder / ('wendy_mcu_' + name + '.bin')).write_bytes(b'firmware')

    def run_step(self, workflow, name):
        return subprocess.run(['bash', '-c', step(workflow, name)], cwd=self.path,
                              env=self.env, capture_output=True, text=True)

    def calls(self):
        p = self.path / 'calls'
        return p.read_text() if p.exists() else ''

    def test_nightly_reruns_use_fresh_utc_tags(self):
        for stamp in ['20261221T095359', '20261221T095400']:
            self.env['STAMP'] = stamp
            result = self.run_step('build.yml', 'Publish unique nightly release')
            self.assertEqual(result.returncode, 0, result.stderr)
            tag = 'nightly-' + stamp
            self.assertIn(f'gh api repos/example/repo/git/refs -f ref=refs/tags/{tag} -f sha=abc123', self.calls())
            self.assertIn(f'gh release create {tag} --verify-tag --prerelease --latest=false', self.calls())
            self.assertIn(f'`{tag}` (commit `abc123`)', (self.path / 'summary').read_text())
        self.assertNotIn('delete', self.calls())
        self.assertNotIn('force', self.calls())
        self.assertIn('wendy_mcu_p4_companion/wendy_mcu_p4_companion.bin', self.calls())

    def test_same_second_collision_uses_next_second(self):
        (self.path / NIGHTLY).mkdir()
        self.env['NEXT_STAMP'] = '20261221T095400'
        result = self.run_step('build.yml', 'Publish unique nightly release')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls().count('gh release create'), 1)
        self.assertIn('sleep 1', self.calls())
        self.assertIn('gh release create nightly-20261221T095400 ', self.calls())
        self.assertNotIn(NIGHTLY, (self.path / 'summary').read_text())

    def test_collision_retries_are_bounded(self):
        (self.path / NIGHTLY).mkdir()
        result = self.run_step('build.yml', 'Publish unique nightly release')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls().count('/git/refs'), 3)
        self.assertEqual(self.calls().count('sleep 1'), 2)
        self.assertNotIn('gh release', self.calls())

    def test_other_tag_failures_stop_immediately(self):
        self.env['REF_ERROR'] = '{"message":"Forbidden"}'
        result = self.run_step('build.yml', 'Publish unique nightly release')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls().count('/git/refs'), 1)
        self.assertNotIn('gh release', self.calls())
        self.assertFalse((self.path / 'summary').exists())

    def test_missing_companion_stops_before_publishing(self):
        (self.path / 'wendy_mcu_p4_companion/wendy_mcu_p4_companion.bin').unlink()
        self.assertNotEqual(self.run_step('build.yml', 'Publish unique nightly release').returncode, 0)
        self.assertEqual(self.calls(), '')

    def test_publication_failure_is_not_hidden(self):
        self.env['GH_EXIT'] = '1'
        self.assertNotEqual(self.run_step('build.yml', 'Publish unique nightly release').returncode, 0)
        self.assertEqual(self.calls().count('gh release create'), 1)
        self.assertNotIn('delete', self.calls())
        self.assertFalse((self.path / 'summary').exists())

    def test_input_validation(self):
        self.assertEqual(self.run_step('promote-release.yml', 'Validate release inputs').returncode, 0)
        for key, value in [('NIGHTLY_TAG', 'nightly'), ('NIGHTLY_TAG', 'main'),
                           ('NIGHTLY_TAG', 'nightly-123-1'), ('NIGHTLY_TAG', 'nightly-20261221T09535'),
                           ('NIGHTLY_TAG', NIGHTLY + ';echo unsafe'), ('VERSION', 'bad')]:
            previous = self.env[key]
            self.env[key] = value
            self.assertNotEqual(self.run_step('promote-release.yml', 'Validate release inputs').returncode, 0)
            self.env[key] = previous

    def test_unpublished_or_wrong_release_cannot_create_stable_tag(self):
        original = json.loads((self.path / 'release.json').read_text())
        for changes in [{'draft': True}, {'prerelease': False}, {'published_at': None}, {'tag_name': 'other'}]:
            (self.path / 'release.json').write_text(json.dumps(original | changes))
            self.assertNotEqual(self.run_step('promote-release.yml', 'Push release tag at selected nightly commit').returncode, 0)
        self.assertNotIn('git ', self.calls())

    def test_tag_without_release_cannot_be_promoted(self):
        (self.path / 'release.json').unlink()
        result = self.run_step('promote-release.yml', 'Push release tag at selected nightly commit')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('git ', self.calls())

    def test_promotion_uses_exact_tag_commit_not_main(self):
        result = self.run_step('promote-release.yml', 'Push release tag at selected nightly commit')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'git fetch --no-tags origin refs/tags/{NIGHTLY}', self.calls())
        self.assertIn('git tag v0.16.1 0123456789012345678901234567890123456789', self.calls())
        self.assertIn('git push origin refs/tags/v0.16.1', self.calls())


if __name__ == '__main__':
    unittest.main()
