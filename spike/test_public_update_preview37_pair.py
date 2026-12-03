"""The public workflow binds .36 → .37 while the earlier menu keeps its own target."""
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_update_preview36_menu_smoke as menu
import public_update_preview36_pair_smoke as previous
import public_update_preview37_pair_smoke as current


def test_workflow_materializes_the_exact_pinned_pair():
    profile = current.profile()
    workflow = (ROOT / '.github/workflows/public-update-preview37-qualification.yml').read_text()
    assert profile.pair['old'] == previous.PAIR['new']
    assert profile.releases['old']['assets'] == previous.PUBLIC_RELEASES['new']['assets']
    for side in ('old', 'new'):
        pin = profile.pair[side]
        for env, key in [('RUN_ID', 'run_id'), ('RUN_ATTEMPT', 'run_attempt'),
                         ('SOURCE_SHA', 'source_commit'), ('MANIFEST_SHA', 'candidate_manifest_sha256')]:
            assert f'{side.upper()}_{env}: "{pin[key]}"' in workflow
    assert f'ref: "{profile.pair["new"]["source_commit"]}"' in workflow
    assert 'public_update_preview37_pair_smoke.py prepare-public' in workflow
    assert 'pattern: native-root-update-*-${{ steps.public_download.outputs.root_gate_run_id }}-${{ steps.public_download.outputs.root_gate_attempt }}' in workflow
    assert current.PINS_FILE in profile.harness_files


def test_menu_uses_only_the_target_of_this_pair():
    exe = Path('/fixture/Slipstream.app/Contents/MacOS/slipstream')
    original = {'pid': 24, 'uid': 501, 'started': 'fixture'}
    for profile, target, other in [(None, menu.VERSION, current.NEW_VERSION),
                                   (current.profile(), current.NEW_VERSION, menu.VERSION)]:
        backend = SimpleNamespace(args=SimpleNamespace(public_pair=profile, output_dir=Path('/fixture')),
                                  uid=501, target=exe.parents[2], initiator=original,
                                  expected={'old': {'app_executable_sha256': 'a' * 64}})
        actor = menu.PublicMenu(backend)
        command, _ = actor.command(press=True)
        assert command[command.index('--expected-version') + 1] == target
        for version in (target, other):
            title = f'Установить Slipstream {version}…'
            report = {'identity': {**original, 'executable': str(exe), 'executable_sha256': 'a' * 64},
                      'status': 'update_pressed', 'installation_attempted': True,
                      'actions': [{'kind': 'press_update', 'attempted': True, 'ax_error': 0, 'title': title}],
                      'update_items': [{'title': title, 'enabled': True}]}
            assert menu.offer_visible(report, version=target) == (target == version)
            if version == target:
                actor.validate(report, pressed=True)
            else:
                with pytest.raises(menu.Refused, match='exact public update'):
                    actor.validate(report, pressed=True)


def test_unpublished_pins_stop_all_entry_points(monkeypatch):
    profile = current.profile()
    from dataclasses import replace
    incomplete = replace(profile, releases={**profile.releases, 'new': {**profile.releases['new'], 'release_id': None}})
    # The existing accepted root is only a fixture to reach publication admission.
    old = {**incomplete.releases['old'], 'release_name': previous.PUBLIC_RELEASES['new']['release_name']}
    incomplete = replace(incomplete, root_gate=previous.ROOT_GATE, releases={**incomplete.releases, 'old': old})
    monkeypatch.setattr(current, 'profile', lambda: incomplete)
    monkeypatch.setattr(previous, 'guard', lambda: pytest.fail('reached native work before public pins'))
    for command in ([], ['prepare-public'], ['root-gate-outputs']):
        with pytest.raises(menu.Refused, match='PENDING published release ID: new'):
            current.main(command)
