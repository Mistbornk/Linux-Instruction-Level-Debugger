#!/usr/bin/env python3
"""Exercise existing commands and their error paths using real Linux children and ptrace."""
from pathlib import Path
import os
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SDB = str(Path(sys.argv.pop(1)).resolve())
FIXTURES = Path(__file__).resolve().parent / 'fixtures'


def symbols(path):
    out = subprocess.check_output(['nm', '-n', str(path)], text=True)
    return {p[2]: int(p[0], 16) for line in out.splitlines()
            if len(p := line.split()) == 3}


class Regression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sdb-practice-tests-')
        cls.root = Path(cls.temp.name)
        cls.targets = {}
        for name in ['loop', 'patch', 'boundary', 'rewrite', 'flags']:
            target = cls.root / name
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-g', str(FIXTURES / (name + '.S')),
                            '-o', str(target)], check=True)
            cls.targets[name] = target
        for mode in range(5):
            target = cls.root / ('behavior' + str(mode))
            subprocess.run(['gcc', '-O0', '-g', '-fPIE', '-pie', '-DMODE=' + str(mode),
                            str(FIXTURES / 'behavior.c'), '-o', str(target)], check=True)
            cls.targets['behavior' + str(mode)] = target
        target = cls.root / 'input'
        subprocess.run(['gcc', '-O0', '-g', str(FIXTURES / 'input.c'),
                        '-o', str(target)], check=True)
        cls.targets['input'] = target
        for case in range(1, 8):
            target = cls.root / ('tasks' + str(case))
            subprocess.run(['gcc', '-O0', '-g', '-no-pie', '-pthread', '-DCASE=' + str(case),
                            str(FIXTURES / 'tasks.c'), '-o', str(target)], check=True)
            cls.targets['tasks' + str(case)] = target
        library = cls.root / 'libconstructor.so'
        source = str(FIXTURES / 'constructor.c')
        subprocess.run(['gcc', '-shared', '-fPIC', '-DLIBRARY', source, '-o', str(library)], check=True)
        target = cls.root / 'constructor'
        subprocess.run(['gcc', source, str(library), '-o', str(target)], check=True)
        cls.targets['constructor'] = target
        cls.sym = {name: symbols(path) for name, path in cls.targets.items()}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def run_session(self, target, commands, expected=0, *, command_file=None):
        argv = ([SDB, '--batch', str(command_file)] if command_file is not None
                else [SDB] + ([str(target)] if target else []))
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            output, _ = proc.communicate('\n'.join(commands) + '\n', timeout=20)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        self.assertEqual(proc.returncode, expected, output)
        return output

    def addr(self, fixture, symbol):
        return format(self.sym[fixture][symbol], 'x')

    def test_invalid_commands_recover(self):
        out = self.run_session(self.targets['loop'], [
            'break', 'break -1', 'break 0x', 'break 123xyz',
            'delete nope', 'delete 999999999999999999999999', 'info reg extra',
            'patch 401000 1z', 'patch 401000 123', 'cont extra', 'cont'], 1)
        self.assertEqual(out.count('** error:'), 10, out)
        self.assertIn('LOOP=10', out)

    def test_empty_lines_are_ignored(self):
        out = self.run_session(None, ['', '   ', 'info break', 'q'])
        self.assertNotIn('error', out)

    def test_batch_load_continue_and_final_line_without_newline(self):
        path = self.root / 'commands with spaces.txt'
        path.write_text('load ' + str(self.targets['loop']) + '\n\ncont')
        out = self.run_session(None, [], command_file=path)
        self.assertIn('LOOP=10', out)
        self.assertIn('exit status 0', out)
        self.assertNotIn('(sdb)', out)

    def test_batch_quit_does_not_execute_following_commands(self):
        path = self.root / 'quit.txt'
        path.write_text('q\nunknown-command\n')
        out = self.run_session(None, [], command_file=path)
        self.assertNotIn('error', out)

    def test_batch_command_errors_continue_but_set_exit_status(self):
        path = self.root / 'invalid.txt'
        path.write_text('unknown-command\ninfo break\n')
        out = self.run_session(None, [], 1, command_file=path)
        self.assertIn('unknown command', out)
        self.assertIn('no breakpoints', out)

    def test_batch_dash_reads_stdin_without_prompt(self):
        out = self.run_session(None, ['info break', 'q'], command_file='-')
        self.assertIn('no breakpoints', out)
        self.assertNotIn('(sdb)', out)

    def test_batch_missing_file_and_read_errors(self):
        for path, message in [(self.root / 'missing.txt', 'cannot open command file'),
                              (self.root, 'read command input')]:
            with self.subTest(path=path):
                out = self.run_session(None, [], 1, command_file=path)
                self.assertIn(message, out)

    def test_batch_empty_file(self):
        path = self.root / 'empty.txt'
        path.write_text('')
        out = self.run_session(None, [], command_file=path)
        self.assertEqual(out, '')

    def test_batch_empty_path_is_rejected(self):
        out = self.run_session(None, [], 1, command_file='')
        self.assertIn('empty command file path', out)

    def test_command_input_does_not_prefetch_target_stdin(self):
        out = self.run_session(self.targets['input'], ['cont', 'hello', 'q'])
        self.assertIn('INPUT=hello', out)
        self.assertIn('exit status 0', out)
        self.assertNotIn('error', out)

    def test_batch_file_leaves_stdin_for_target(self):
        path = self.root / 'target-input.txt'
        path.write_text('load ' + str(self.targets['input']) + '\ncont\nq\n')
        out = self.run_session(None, ['hello'], command_file=path)
        self.assertIn('INPUT=hello', out)
        self.assertIn('exit status 0', out)
        self.assertNotIn('(sdb)', out)

    def test_zero_original_byte(self):
        site = self.addr('patch', 'zero_site')
        out = self.run_session(self.targets['patch'], [
            'break ' + site, 'cont', 'si', 'delete 0', 'cont'])
        self.assertIn('hit a breakpoint at 0x' + site, out)
        self.assertIn('exit status 0', out)

    def test_patch_over_breakpoint_updates_original(self):
        site = self.addr('patch', 'patch_site')
        out = self.run_session(self.targets['patch'], [
            'break ' + site, 'patch ' + site + ' 97', 'cont', 'delete 0', 'cont'])
        self.assertIn('hit a breakpoint', out)
        self.assertIn('exit status 7', out)

    def test_invalid_patch_preserves_breakpoint(self):
        site = self.addr('patch', 'patch_site')
        out = self.run_session(self.targets['patch'], [
            'break ' + site, 'patch ' + site + ' cc', 'patch ' + site + ' 9z',
            'cont', 'delete 0', 'cont'], 1)
        self.assertIn('hit a breakpoint', out)
        self.assertIn('exit status 0', out)

    def test_single_step_exit_and_reload(self):
        out = self.run_session(self.targets['loop'], [
            'break ' + self.addr('loop', 'exit_call'), 'cont', 'si',
            'info break', 'load ' + str(self.targets['loop']), 'cont'])
        self.assertEqual(out.count('LOOP=10'), 2, out)
        self.assertIn('no breakpoints', out)
        self.assertEqual(out.count('exit status 0'), 2, out)

    def test_breakpoint_ids_reset(self):
        site = self.addr('loop', 'loop_body')
        out = self.run_session(self.targets['loop'], ['break ' + site, 'delete 0',
            'cont', 'load ' + str(self.targets['loop']), 'break ' + site, 'delete 0', 'cont'])
        self.assertEqual(out.count('delete breakpoint 0'), 2, out)

    def test_syscall_at_breakpoint_preserves_entry_exit(self):
        out = self.run_session(self.targets['loop'], [
            'break ' + self.addr('loop', 'write_call'), 'cont', 'syscall', 'syscall', 'cont'])
        self.assertIn('enter a syscall(1)', out)
        self.assertIn('leave a syscall(1) = 8', out)
        self.assertIn('exit status 0', out)

    def test_step_from_syscall_entry_does_not_inject_sigtrap(self):
        out = self.run_session(self.targets['loop'], ['syscall', 'si', 'si', 'cont'])
        self.assertEqual(out.count('single-step stop'), 2, out)
        self.assertNotIn('signal', out)
        self.assertIn('exit status 0', out)

    def test_continue_from_syscall_entry_with_breakpoint_after_it(self):
        site = format(self.sym['loop']['write_call'] + 2, 'x')
        out = self.run_session(self.targets['loop'], ['break ' + site, 'syscall', 'cont', 'cont'])
        self.assertIn('hit a breakpoint at 0x' + site, out)
        self.assertNotIn('signal', out)
        self.assertIn('exit status 0', out)

    def test_syscall_mode_still_hits_breakpoints(self):
        out = self.run_session(self.targets['loop'], [
            'break ' + self.addr('loop', 'loop_body')] + ['syscall'] * 12 + ['cont'])
        self.assertEqual(out.count('hit a breakpoint'), 10, out)
        self.assertIn('enter a syscall(1)', out)
        self.assertIn('leave a syscall(1) = 8', out)

    def test_step_into_signal_handler_is_a_step(self):
        out = self.run_session(self.targets['behavior1'], ['cont', 'si', 'cont'])
        self.assertIn('single-step stop', out)
        self.assertNotIn('stopped by signal 5', out)
        self.assertIn('HANDLED=10', out)

    def test_forked_child_does_not_inherit_breakpoints(self):
        for fixture in ['tasks1', 'tasks2']:
            with self.subTest(fixture=fixture):
                # The parent may also stop for SIGCHLD, so allow spare resumes.
                out = self.run_session(self.targets[fixture], [
                    'break ' + self.addr(fixture, 'work'), 'cont', 'cont', 'cont', 'q'])
                self.assertIn('CHILD signal=0 exit=7', out)
                self.assertEqual(out.count('hit a breakpoint'), 1, out)
                self.assertIn('PARENT work=7', out)

    def test_threads_are_refused_instead_of_killed_by_a_breakpoint(self):
        site = 'break ' + self.addr('tasks3', 'work')
        out = self.run_session(self.targets['tasks3'], [
            site, 'cont', 'info break', 'load ' + str(self.targets['loop']), 'cont'], 1)
        self.assertIn('threads are not supported', out)
        self.assertNotIn('terminated by signal', out)
        self.assertIn('LOOP=10', out)

    def test_threaded_target_runs_without_breakpoints(self):
        out = self.run_session(self.targets['tasks3'], ['cont'])
        self.assertIn('warning: target created a thread', out)
        self.assertIn('JOINED', out)
        self.assertIn('exit status 0', out)

    def test_nonblocking_stdin_set_by_target(self):
        proc = subprocess.Popen([SDB, str(self.targets['tasks4'])], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                start_new_session=True)
        try:
            proc.stdin.write('cont\n')
            proc.stdin.flush()
            output = ''
            while 'stopped by signal' not in output:
                line = proc.stdout.readline()
                if not line: self.fail('debugger exited early: ' + output)
                output += line
            time.sleep(0.5)  # Let SDB reach an empty, now non-blocking stdin.
            rest, _ = proc.communicate('cont\n', timeout=20)
            output += rest
        finally:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
        self.assertEqual(proc.returncode, 0, output)
        self.assertIn('NONBLOCK', output)

    def test_refused_write_keeps_the_session(self):
        out = self.run_session(self.targets['tasks5'], [
            'cont', 'break 10000000', 'info break', 'cont', 'cont'], 1)
        self.assertIn('memory write failed', out)
        self.assertIn('no breakpoints', out)
        self.assertIn('MAPPED', out)
        self.assertIn('exit status 0', out)

    def test_delete_breakpoint_after_unmap(self):
        out = self.run_session(self.targets['tasks6'], [
            'cont', 'break 10000000', 'cont', 'cont', 'delete 0', 'info break', 'cont'])
        self.assertIn('hit a breakpoint at 0x10000000', out)
        self.assertIn('no breakpoints', out)
        self.assertIn('MAPPED', out)

    def test_rewritten_code_is_not_corrupted(self):
        site = self.addr('rewrite', 'rewritten')
        out = self.run_session(self.targets['rewrite'], [
            'break ' + site, 'break ' + self.addr('rewrite', 'second_call'), 'cont', 'cont',
            'info break', 'si', 'si', 'cont'])
        self.assertIn('breakpoint 0 is inactive', out)
        self.assertIn('0\t0x' + site + '\t(inactive)', out)
        self.assertEqual(out.count('is inactive'), 1, out)
        self.assertRegex(out, r'=>\s+' + site + r': 31 c0 ')
        self.assertIn('exit status 2', out)

    def test_breakpoint_can_be_set_again_on_rewritten_code(self):
        site = self.addr('rewrite', 'rewritten')
        out = self.run_session(self.targets['rewrite'], [
            'break ' + site, 'break ' + self.addr('rewrite', 'second_call'), 'cont', 'cont',
            'delete 0', 'break ' + site, 'cont', 'cont'])
        self.assertEqual(out.count('hit a breakpoint at 0x' + site), 2, out)
        self.assertIn('exit status 2', out)

    def test_stepping_pushf_does_not_leak_the_trap_flag(self):
        for commands in [['si'] * 5 + ['cont'],
                         ['break ' + self.addr('flags', 'push_flags'),
                          'break ' + self.addr('flags', 'push_flags16')] + ['cont'] * 3]:
            with self.subTest(commands=commands):
                out = self.run_session(self.targets['flags'], commands)
                self.assertNotIn('signal', out)
                self.assertIn('exit status 0', out)

    def test_nonblocking_stdout_does_not_lose_output(self):
        proc = subprocess.Popen([SDB, '--batch', '-', str(self.targets['tasks7'])],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            proc.stdin.write('cont\ninfo reg\ncont\n')
            proc.stdin.close()
            proc.stdin = None
            time.sleep(1)  # Keep the pipe full while SDB reports the stop.
            output, _ = proc.communicate(timeout=20)
        finally:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
        self.assertEqual(proc.returncode, 0)
        self.assertIn('stopped by signal 10', output)
        self.assertIn('$rip', output)
        self.assertIn('exit status 0', output)

    def test_signal_from_library_constructor_does_not_abort_load(self):
        out = self.run_session(self.targets['constructor'], ['cont'])
        self.assertIn('entry point', out)
        self.assertIn('CONSTRUCTED=10', out)

    def test_signal_is_reported_then_forwarded(self):
        out = self.run_session(self.targets['behavior1'], ['cont', 'cont'])
        self.assertIn('stopped by signal 10', out)
        self.assertIn('HANDLED=10', out)
        self.assertNotIn('syscall(', out)

    def test_fatal_signal_and_native_int3(self):
        for fixture, signo in [('behavior2', 4), ('behavior3', 5)]:
            with self.subTest(fixture=fixture):
                out = self.run_session(self.targets[fixture], ['cont', 'cont', 'info break'])
                self.assertIn('stopped by signal ' + str(signo), out)
                self.assertIn('terminated by signal ' + str(signo), out)
                self.assertNotIn('hit a breakpoint', out)

    def test_exec_replacement_closes_old_session(self):
        out = self.run_session(self.targets['behavior4'], ['cont', 'info break',
            'load ' + str(self.targets['loop']), 'cont'], 1)
        self.assertIn('old session closed', out)
        self.assertIn('LOOP=10', out)

    def test_invalid_elf_and_exec_failure_recover(self):
        malformed = self.root / 'malformed'
        malformed.write_bytes(b'not an ELF file')
        noexec = self.root / 'noexec'
        noexec.write_bytes(self.targets['loop'].read_bytes())
        noexec.chmod(0o600)
        out = self.run_session(None, ['load /no/such/program', 'load ' + str(malformed),
            'load ' + str(noexec), 'load ' + str(self.targets['loop']), 'cont'], 1)
        self.assertEqual(out.count('** error:'), 3, out)
        self.assertIn('LOOP=10', out)

    def test_pie_entry_and_relative_breakpoint(self):
        target = self.targets['behavior0']
        entry = int(re.search(r'Entry point address:\s*(0x[0-9a-f]+)',
                    subprocess.check_output(['readelf', '-h', str(target)], text=True)).group(1), 16)
        # Typical PIE starts at ELF virtual page 0; test derives main from nm.
        main = self.sym['behavior0']['main']
        for _ in range(3):
            out = self.run_session(target, ['breakrva ' + format(main, 'x'), 'cont', 'cont'])
            loaded = int(re.search(r'entry point: 0x([0-9a-f]+)', out).group(1), 16)
            hit = int(re.search(r'hit a breakpoint at 0x([0-9a-f]+)', out).group(1), 16)
            self.assertEqual(hit - loaded, main - entry, out)
            self.assertIn('NORMAL=1', out)

    def test_disassembly_at_last_executable_byte(self):
        target = self.targets['boundary']
        # Set the entry to the final executable byte. Static initial RIP already
        # equals entry, so display must decode exactly its one-byte RET safely.
        patched = self.root / 'boundary-entry'
        data = bytearray(target.read_bytes())
        address = self.sym['boundary']['last_instruction']
        data[24:32] = address.to_bytes(8, 'little')
        patched.write_bytes(data)
        patched.chmod(0o700)
        out = self.run_session(patched, ['q'])
        self.assertIn('ret', out)
        self.assertEqual(len(re.findall(r'^\s*=> ', out, re.M)), 1, out)
        self.assertNotIn('out of the range', out)

    def test_external_kill_then_reload(self):
        proc = subprocess.Popen([SDB, str(self.targets['loop'])], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        try:
            output = b''
            deadline = time.monotonic() + 10
            while not output.endswith(b'(sdb) '):
                if time.monotonic() > deadline: self.fail('initial prompt timeout')
                if selector.select(0.1):
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk: self.fail('debugger exited before prompt')
                    output += chunk
            children = Path('/proc/{}/task/{}/children'.format(proc.pid, proc.pid)).read_text().split()
            self.assertEqual(len(children), 1)
            child = int(children[0])
            os.kill(child, signal.SIGKILL)
            deadline = time.monotonic() + 10
            while True:
                state = Path('/proc/{}/status'.format(child)).read_text()
                if re.search(r'^State:\s+Z', state, re.M): break
                if time.monotonic() > deadline: self.fail('tracee did not terminate')
                time.sleep(0.01)
            rest, _ = proc.communicate(('load ' + str(self.targets['loop']) + '\ncont\n').encode(), timeout=10)
            output += rest
            self.assertEqual(proc.returncode, 0, output.decode())
            self.assertIn(b'LOOP=10', output)
        finally:
            selector.close()
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
            proc.stdout.close()

    def test_eof_reaps_child_and_repeated_disassembly_has_no_fd_leak(self):
        proc = subprocess.Popen([SDB, str(self.targets['loop'])], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        def command(text=None):
            if text is not None:
                proc.stdin.write((text + '\n').encode())
                proc.stdin.flush()
            output = b''
            deadline = time.monotonic() + 10
            while not output.endswith(b'(sdb) '):
                if time.monotonic() >= deadline: self.fail('prompt timeout: ' + repr(output))
                if selector.select(0.1):
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk: self.fail('unexpected EOF: ' + repr(output))
                    output += chunk
            return output.decode()
        try:
            command()
            children = Path('/proc/{}/task/{}/children'.format(proc.pid, proc.pid)).read_text().split()
            self.assertEqual(len(children), 1)
            child = int(children[0])
            before = len(list(Path('/proc/{}/fd'.format(proc.pid)).iterdir()))
            site = self.addr('loop', 'loop_body')
            command('break ' + site)
            for _ in range(10):
                command('cont')
                command('si')
            after = len(list(Path('/proc/{}/fd'.format(proc.pid)).iterdir()))
            self.assertEqual(after, before)
            proc.stdin.close()
            proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(Path('/proc/' + str(child)).exists(), 'owned child not reaped on EOF')
        finally:
            selector.close()
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
            proc.stdout.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
