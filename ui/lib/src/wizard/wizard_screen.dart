import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:window_manager/window_manager.dart';

import '../services/honor_backend.dart';

enum StepStatus { pending, active, done, error }

class _StepState {
  final String id;
  final String label;
  StepStatus status;
  String detail;

  _StepState(this.id, this.label)
      : status = StepStatus.pending,
        detail = '';
}

class WizardScreen extends StatefulWidget {
  const WizardScreen({super.key});

  @override
  State<WizardScreen> createState() => _WizardScreenState();
}

class _WizardScreenState extends State<WizardScreen>
    with SingleTickerProviderStateMixin {
  final _backend = HonorBackend();
  StreamSubscription<BackendEvent>? _eventSub;
  late final AnimationController _pulse;

  bool _backendReady = false;
  bool _phase = false; // false = welcome, true = wizard
  bool _running = false;
  String _phaseLabel = '';
  String _outDir = '';
  String _apkPath = '';
  String _terminal = ''; // '', 'unlocked', 'done', 'aborted'
  String _error = '';
  DeviceInfo? _device;
  Map<String, dynamic>? _report;
  final List<_StepState> _steps = [];

  String _resolveDefaultApk() {
    final env = Platform.environment['HONOR_DFROOT_APK'];
    if (env != null && env.isNotEmpty) return env;
    try {
      final own = Platform.resolvedExecutable;
      if (own.isNotEmpty) {
        final dir = File(own).parent.path;
        final beside = '$dir${Platform.pathSeparator}DFRoot.apk';
        if (File(beside).existsSync()) return beside;
      }
    } catch (_) {}
    final sep = Platform.pathSeparator;
    if (File('vendor${sep}DFRoot.apk').existsSync()) {
      return 'vendor${sep}DFRoot.apk';
    }
    if (File('DFRoot.apk').existsSync()) return 'DFRoot.apk';
    return 'vendor${sep}DFRoot.apk';
  }

  @override
  void initState() {
    super.initState();
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        '.';
    _outDir = '$home${Platform.pathSeparator}honor-mtk-unlocker-output';
    _apkPath = _resolveDefaultApk();
    _pulse = AnimationController(
        vsync: this, duration: const Duration(milliseconds: 1100))
      ..repeat(reverse: true);
    _eventSub = _backend.events.listen((ev) {
      if (!mounted) return;
      if (ev.kind == 'progress') {
        final msg = ev.data['message'] as String?;
        if (msg != null && msg.isNotEmpty) {
          setState(() => _phaseLabel = msg);
        }
      }
    });
    _bootBackend();
    Timer(const Duration(milliseconds: 3200), () {
      if (mounted) setState(() => _phase = true);
    });
  }

  Future<void> _bootBackend() async {
    try {
      await _backend.start(outDir: _outDir);
      await _backend.call('ping');
      if (mounted) setState(() => _backendReady = true);
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = 'Could not start the Rust core: $e';
          _phase = true;
        });
      }
    }
  }

  @override
  void dispose() {
    _eventSub?.cancel();
    _pulse.dispose();
    _backend.stop();
    super.dispose();
  }

  // ---- step tracking ------------------------------------------------------

  _StepState _step(String id, String label) {
    for (final s in _steps) {
      if (s.id == id) return s;
    }
    final s = _StepState(id, label);
    _steps.add(s);
    return s;
  }

  void _begin(String id, String label, String detail) {
    setState(() {
      _phaseLabel = detail;
      for (final s in _steps) {
        s.status = (s.id == id) ? StepStatus.active : s.status;
      }
      final s = _step(id, label);
      s.status = StepStatus.active;
      s.detail = detail;
    });
  }

  void _done(String id, [String? detail]) {
    setState(() {
      final s = _step(id, '');
      s.status = StepStatus.done;
      if (detail != null) s.detail = detail;
    });
  }

  void _fail(String id, String detail) {
    setState(() {
      final s = _step(id, '');
      s.status = StepStatus.error;
      s.detail = detail;
    });
  }

  // ---- dialogs ------------------------------------------------------------

  Future<bool?> _notice({
    required String title,
    required String body,
    String ok = 'OK',
    String? cancel,
    int okAfterSeconds = 0,
  }) {
    return showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _NoticeDialog(
        title: title,
        body: body,
        okLabel: ok,
        cancelLabel: cancel,
        okAfterSeconds: okAfterSeconds,
      ),
    );
  }

  Future<String?> _chooseRootMethod() {
    return showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Temporary root required'),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'This tool needs a temporary root shell (uid 0) over ADB to '
                'back up and patch LK. Choose how you want to provide root:',
              ),
              const SizedBox(height: 14),
              Card(
                margin: EdgeInsets.zero,
                child: ListTile(
                  leading: const Icon(Icons.terminal_rounded),
                  title: const Text('Use your own temp root (su / adb root)'),
                  subtitle: const Text(
                    'Recommended for MagicOS 10 / 11 (TimerRoot, MultiRoot, '
                    'KernelSU late-load, or Magisk). Grant root to Shell '
                    '(com.android.shell), then recheck.',
                  ),
                  onTap: () => Navigator.pop(ctx, 'custom'),
                ),
              ),
              const SizedBox(height: 10),
              Card(
                margin: EdgeInsets.zero,
                child: ListTile(
                  leading: const Icon(Icons.bolt_rounded),
                  title: const Text('Try built-in DFRoot'),
                  subtitle: const Text(
                    '1-click temp root for older security patches (e.g. Honor '
                    '90 Lite on MagicOS 7.1 / 9). May fail on newer patches.',
                  ),
                  onTap: () => Navigator.pop(ctx, 'dfroot'),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
        ],
      ),
    );
  }

  Future<String?> _askApk() {
    final c = TextEditingController(text: _apkPath);
    return showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('DFRoot.apk'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('Path to the DFRoot.apk the tool should install.'),
            const SizedBox(height: 12),
            TextField(
              controller: c,
              decoration: const InputDecoration(
                border: OutlineInputBorder(),
                labelText: 'APK path',
              ),
              onSubmitted: (v) => Navigator.pop(ctx, v.trim()),
            ),
          ],
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, c.text.trim()),
            child: const Text('Use'),
          ),
        ],
      ),
    );
  }

  // ---- flow ---------------------------------------------------------------

  Future<void> _run() async {
    if (_running) return;
    _running = true;
    setState(() {
      _steps.clear();
      _terminal = '';
      _error = '';

      _report = null;
    });

    try {
      await _checks();
      if (_terminal.isNotEmpty) return; // already unlocked / cancelled
      await _rootPhase();
      if (_terminal.isNotEmpty) return; // cancelled
      await _dumpPhase();
      await _patchConfirmPhase();
      if (_terminal.isNotEmpty) return; // cancelled
      await _writePhase();
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = '$e';
        });
        await _notice(title: 'Error', body: '$e', ok: 'OK');
      }
    } finally {
      if (mounted) setState(() => _running = false);
    }
  }

  Future<void> _checks() async {
    _begin('output', 'Output folder', 'Verifying output folder exists…');
    await _ensureBackend();
    final out = await _backend.call('ensure_outdir');
    if (out['created'] == true) {
      await _notice(title: 'Notice', body: 'Creating output_folder in home.');
      _done('output', 'Created $_outDir');
    } else {
      _done('output', _outDir);
    }

    _begin('device', 'Device', 'Verifying device connection…');
    while (true) {
      DeviceInfo? info;
      String? checkErr;
      try {
        info = DeviceInfo.fromJson(await _backend.call('check'));
      } catch (e) {
        info = null;
        checkErr = '$e';
      }
      if (info == null) {
        final retry = await _notice(
          title: 'Device not ready',
          body: 'Connect your Honor device with USB debugging enabled to '
              'continue.\n\nDetails: $checkErr',
          ok: 'Retry',
          cancel: 'Cancel',
        );
        if (retry != true) {
          _fail('device', checkErr ?? 'Cancelled');
          setState(() => _terminal = 'aborted');
          return;
        }
        continue;
      }
      _device = info;
      if (info.supported) {
        _done('device', '${info.model} connected');
        break;
      }
      if (!info.isMtk) {
        await _notice(
          title: 'Notice',
          body: 'Snapdragon / non-MediaTek device detected (${info.model}, '
              'platform ${info.platform.isEmpty ? 'unknown' : info.platform}). '
              'Honor MTK Unlocker only supports MediaTek devices.',
        );
        setState(() => _terminal = 'rejected');
        return;
      }
      // Honor MediaTek device that is not the 90 Lite: offer a read-only
      // support pack so a GitHub PR can be filed with real artifacts.
      final go = await _notice(
        title: 'Unsupported device',
        body: '${info.model} is not supported yet. Create a support pack with '
            'LK dumps to open a GitHub pull request for your device?',
        ok: 'Continue',
        cancel: 'Cancel',
      );
      if (go != true) {
        setState(() => _terminal = 'aborted');
        return;
      }
      await _supportDumpPhase();
      return;
    }

    if (_device!.bootloaderUnlocked == true) {
      await _notice(
          title: 'Notice', body: 'Your bootloader is already unlocked!');
      setState(() => _terminal = 'unlocked');
      return;
    }
  }

  /// Standalone entry point for the "Create support pack (PR)" button on the
  /// start card. Ensures backend, output dir, and error handling.
  Future<void> _runSupportPack() async {
    if (_running) return;
    _running = true;
    setState(() {
      _steps.clear();
      _terminal = '';
      _error = '';
      _report = null;
    });
    try {
      _begin('output', 'Output folder', 'Verifying output folder exists…');
      await _ensureBackend();
      await _backend.call('ensure_outdir');
      _done('output', _outDir);

      _begin('device', 'Device', 'Verifying device connection…');
      _device = DeviceInfo.fromJson(await _backend.call('check'));
      _done('device', '${_device!.model} connected');

      await _supportDumpPhase();
    } catch (e) {
      if (mounted) {
        setState(() => _error = '$e');
        await _notice(title: 'Error', body: '$e', ok: 'OK');
      }
    } finally {
      if (mounted) setState(() => _running = false);
    }
  }

  /// Support dump for an unsupported Honor MediaTek device. Read-only on the
  /// device side; produces a manifest plus partition dumps for a GitHub issue.
  Future<void> _supportDumpPhase() async {
    _begin('dump', 'Support dump', 'Attempting temp root…');
    var rootError = '';
    try {
      await _rootPhase();
      if (_terminal.isNotEmpty) return; // cancelled
    } catch (e) {
      rootError = '$e';
    }
    if (_terminal.isNotEmpty) return;
    _begin('dump', 'Support pack', 'Dumping LK slots…');
    final res = await _backend.call('dump_support', {'root_error': rootError});
    _done('dump', 'Support pack saved');
    setState(() {
      _terminal = 'dumped';
      _report = res;
    });
  }

  Future<void> _rootPhase() async {
    if (_terminal.isNotEmpty) return; // already stopped
    final already = _device?.rootPresent ?? false;
    if (already) {
      _done('dfroot', 'Root already active (uid 0)');
      return;
    }

    // Re-check for an existing `su` / `adb root` session before prompting.
    try {
      final det = await _backend.call('root_detect');
      if (det['root'] == true) {
        _done('dfroot', 'Root already active (uid 0)');
        return;
      }
    } catch (_) {}

    while (true) {
      final choice = await _chooseRootMethod();
      if (choice == null) {
        setState(() => _terminal = 'aborted');
        return;
      }

      if (choice == 'custom') {
        _begin('dfroot', 'Temp root', 'Waiting for external root (su / adb root)…');
        while (true) {
          final check = await _notice(
            title: 'Provide temporary root',
            body: 'Run your temp-root tool (such as TimerRoot, MultiRoot, '
                'KernelSU late-load, or Magisk) on your phone and grant root '
                'to Shell (com.android.shell / ADB).\n\n'
                'Once root is active, click Recheck root.',
            ok: 'Recheck root',
            cancel: 'Back',
          );
          if (check != true) break;
          final det = await _backend.call('root_detect');
          if (det['root'] == true) {
            _done('dfroot', 'Root verified (uid 0)');
            return;
          }
          await _notice(
            title: 'Root not detected yet',
            body: 'ADB shell is not uid 0 and `su -c id` did not return root. '
                'Make sure your temp-root succeeded and Shell has root '
                'permission in your superuser manager, then try again.',
            ok: 'OK',
          );
        }
        continue;
      }

      // Built-in DFRoot path
      _begin('dfroot', 'DFRoot', 'Preparing DFRoot…');
      if (_apkPath.isEmpty || !File(_apkPath).existsSync()) {
        final p = await _askApk();
        if (p == null || p.isEmpty) {
          continue;
        }
        _apkPath = p;
      }

      final prep = await _backend.call('root_prepare', {'apk': _apkPath});
      if (prep['already_root'] == true) {
        _done('dfroot', 'Root already active (uid 0)');
        return;
      }
      await _notice(
        title: 'Launch DFRoot on your phone',
        body: 'DFRoot has been installed and opened on your phone.\n\n'
            '1. Accept any Play Protect or USB install prompt if shown.\n'
            '2. Tap LAUNCH ROOT in DFRoot on your phone.\n'
            '3. Wait a moment, then click OK.\n\n'
            'If DFRoot says not vulnerable or crashes, your security patch '
            'may be too new; cancel waiting to switch to another temp-root '
            'like TimerRoot or KernelSU.',
        okAfterSeconds: 3,
      );

      var rooted = false;
      for (var attempt = 0; attempt < 3 && !rooted; attempt++) {
        _begin('dfroot', 'DFRoot',
            'Waiting for DFRoot channel (attempt ${attempt + 1}/3)…');
        try {
          await _backend.call('root_wait');
          rooted = true;
        } catch (e) {
          final retry = await _notice(
            title: 'DFRoot did not get root',
            body: 'Tap LAUNCH ROOT in DFRoot on your phone and click Retry, '
                'or click Switch method to use your own temp-root '
                '(TimerRoot / KernelSU / Magisk).\n\nDetails: $e',
            ok: attempt < 2 ? 'Retry' : 'Switch method',
            cancel: attempt < 2 ? 'Switch method' : null,
          );
          if (attempt >= 2 || retry != true) {
            break;
          }
        }
      }
      if (rooted) {
        _done('dfroot', 'Root verified (uid 0)');
        return;
      }
      // Loop back to _chooseRootMethod() so the user can try custom root or cancel.
    }
  }

  Future<void> _dumpPhase() async {
    _begin('dump', 'Dump', 'All checks done, dumping LK.');
    final names = ['lk_a', 'lk_b'];
    for (final name in names) {
      await _backend.call('read_partition', {'name': name, 'max_mb': 16});
    }
    _done('dump', 'LK dumped and parsed');
  }

  Future<void> _patchConfirmPhase() async {
    if (_terminal.isNotEmpty) return; // already stopped
    _begin('patch', 'Patch', 'Patching LK');
    final plan = UnlockPlan.fromJson(await _backend.call('unlock_plan'));

    if (!plan.proceed) {
      _fail('patch', plan.whyNot.join('; '));
      final msg = StringBuffer('Unable to patch LK, unsupported firmware.\n\n');
      msg.writeln(plan.whyNot.join('\n'));
      msg.writeln();
      msg.writeln(
          'You can create a support pack with LK dumps to open a GitHub pull '
          'request for your build.');
      final go = await _notice(
        title: 'Unsupported firmware',
        body: msg.toString(),
        ok: 'Create support pack',
        cancel: 'Cancel',
      );
      if (go != true) {
        setState(() => _terminal = 'aborted');
        return;
      }
      await _supportDumpPhase();
      return;
    }
    _done('patch', 'Patch verified for ${plan.lkA['variant'] ?? 'build'}');

    final body =
        StringBuffer('This action cannot be reversed once ran, confirm the '
            'LK write.\n\n');
    body.writeAll(plan.warnings, '\n');
    final confirm = await _notice(
      title: 'Warning',
      body: body.toString(),
      ok: 'OK',
      cancel: 'Cancel',
      okAfterSeconds: 5,
    );
    if (confirm != true) {
      setState(() => _terminal = 'aborted');
    }
  }

  Future<void> _writePhase() async {
    _begin('write', 'Write', 'Writing and verifying LK');
    final report = await _backend.call('unlock_execute');
    _report = report;
    _done('write', 'Write completed');
    if (report['readback_ok'] == true) {
      _done('readback', 'Readback verified');
    } else {
      _fail('readback', 'Readback verification failed');
    }
    setState(() => _terminal = 'done');
  }

  Future<void> _ensureBackend() async {
    if (!_backendReady) {
      await _bootBackend();
      if (!_backendReady) {
        throw StateError(_error);
      }
    }
  }

  Future<void> _fetchAdb() async {
    try {
      await _ensureBackend();
      final res = await _backend.call('fetch_adb');
      await _notice(
        title: 'adb ready',
        body: 'adb installed at ${res['adb']}.',
      );
    } catch (e) {
      await _notice(title: 'Download failed', body: '$e');
    }
  }

  // ---- UI -----------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Column(
        children: [
          const _WindowTitleBar(),
          Expanded(
            child: AnimatedSwitcher(
              duration: const Duration(milliseconds: 600),
              child: _phase ? _buildWizard(context) : _buildWelcome(context),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildWelcome(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      key: const ValueKey('welcome'),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [scheme.primaryContainer, scheme.tertiaryContainer],
        ),
      ),
      child: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ScaleTransition(
              scale: Tween(begin: 0.9, end: 1.08).animate(
                CurvedAnimation(parent: _pulse, curve: Curves.easeInOut),
              ),
              child: Container(
                width: 112,
                height: 112,
                decoration: BoxDecoration(
                  color: scheme.primary.withValues(alpha: 0.14),
                  shape: BoxShape.circle,
                ),
                child: Icon(Icons.lock_open_rounded,
                    size: 54, color: scheme.primary),
              ),
            ),
            const SizedBox(height: 28),
            Text(
              'Welcome to Honor MTK Unlocker',
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                    fontWeight: FontWeight.w700,
                    color: scheme.onPrimaryContainer,
                  ),
            ),
            const SizedBox(height: 10),
            Text(
              'preparing…',
              style: TextStyle(
                  color: scheme.onPrimaryContainer.withValues(alpha: 0.7)),
            ),
            const SizedBox(height: 24),
            SizedBox(
              width: 24,
              height: 24,
              child: CircularProgressIndicator(
                  strokeWidth: 2.6, color: scheme.primary),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildWizard(BuildContext context) {
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 12, 20, 20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _CurrentPhaseCard(
              label: _phaseLabel,
              busy: _running,
              error: _error,
            ),
            const SizedBox(height: 12),
            Expanded(
              child: _steps.isEmpty && !_running
                  ? _StartCard(
                      onStart: _run,
                      onSupportPack: _runSupportPack,
                      onFetchAdb: _fetchAdb,
                    )
                  : ListView(
                      children: [
                        for (final s in _steps) _StepTile(state: s),
                        const SizedBox(height: 12),
                        if (_terminal == 'done' && _report != null)
                          _DoneCard(report: _report!, onRestart: _reset)
                        else if (_terminal == 'unlocked')
                          _TerminalCard(
                            icon: Icons.verified_outlined,
                            title: 'Bootloader already unlocked',
                            message: 'Nothing to do. Enjoy your device!',
                            onRestart: _reset,
                          )
                        else if (_terminal == 'aborted')
                          _TerminalCard(
                            icon: Icons.stop_circle_outlined,
                            title: 'Cancelled',
                            message: 'No changes were written.',
                            onRestart: _reset,
                          )
                        else if (_terminal == 'rejected')
                          _TerminalCard(
                            icon: Icons.block,
                            title: 'Non-MediaTek device',
                            message:
                                'Honor MTK Unlocker only supports MediaTek '
                                'devices. No dumps were taken.',
                            onRestart: _reset,
                          )
                        else if (_terminal == 'dumped' && _report != null)
                          _SupportDumpCard(report: _report!, onRestart: _reset)
                        else if (_error.isNotEmpty && !_running)
                          _TerminalCard(
                            icon: Icons.error_outline,
                            title: 'Stopped',
                            message: _error,
                            onRestart: _reset,
                          ),
                      ],
                    ),
            ),
          ],
        ),
      ),
    );
  }

  void _reset() {
    setState(() {
      _steps.clear();
      _terminal = '';
      _error = '';
      _report = null;
      _phaseLabel = '';
    });
  }
}

// ---------------------------------------------------------------------------

class _WindowTitleBar extends StatefulWidget {
  const _WindowTitleBar();

  @override
  State<_WindowTitleBar> createState() => _WindowTitleBarState();
}

class _WindowTitleBarState extends State<_WindowTitleBar> with WindowListener {
  bool _maximized = false;

  @override
  void initState() {
    super.initState();
    windowManager.addListener(this);
    _syncMaximized();
  }

  Future<void> _syncMaximized() async {
    try {
      final m = await windowManager.isMaximized();
      if (mounted) setState(() => _maximized = m);
    } catch (_) {}
  }

  @override
  void dispose() {
    windowManager.removeListener(this);
    super.dispose();
  }

  @override
  void onWindowMaximize() {
    if (mounted) setState(() => _maximized = true);
  }

  @override
  void onWindowUnmaximize() {
    if (mounted) setState(() => _maximized = false);
  }

  Future<void> _toggleMaximize() async {
    if (_maximized) {
      await windowManager.unmaximize();
    } else {
      await windowManager.maximize();
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Material(
      color: scheme.surfaceContainerLow,
      child: Container(
        height: 40,
        decoration: BoxDecoration(
          border: Border(
            bottom: BorderSide(
              color: scheme.outlineVariant.withValues(alpha: 0.5),
            ),
          ),
        ),
        child: Row(
          children: [
            Expanded(
              child: GestureDetector(
                behavior: HitTestBehavior.translucent,
                onDoubleTap: _toggleMaximize,
                child: DragToMoveArea(
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 14),
                    child: Row(
                      children: [
                        Icon(
                          Icons.lock_open_rounded,
                          size: 18,
                          color: scheme.primary,
                        ),
                        const SizedBox(width: 8),
                        Text(
                          'Honor MTK Unlocker',
                          style:
                              Theme.of(context).textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w700,
                                    color: scheme.onSurface,
                                  ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            _TitleBarButton(
              tooltip: 'Minimize',
              icon: Icons.remove_rounded,
              onPressed: () => windowManager.minimize(),
            ),
            _TitleBarButton(
              tooltip: _maximized ? 'Restore' : 'Maximize',
              icon: _maximized
                  ? Icons.filter_none_rounded
                  : Icons.crop_square_rounded,
              iconSize: 15,
              onPressed: _toggleMaximize,
            ),
            _TitleBarButton(
              tooltip: 'Close',
              icon: Icons.close_rounded,
              isClose: true,
              onPressed: () => windowManager.close(),
            ),
          ],
        ),
      ),
    );
  }
}

class _TitleBarButton extends StatefulWidget {
  const _TitleBarButton({
    required this.tooltip,
    required this.icon,
    required this.onPressed,
    this.iconSize = 17,
    this.isClose = false,
  });

  final String tooltip;
  final IconData icon;
  final VoidCallback onPressed;
  final double iconSize;
  final bool isClose;

  @override
  State<_TitleBarButton> createState() => _TitleBarButtonState();
}

class _TitleBarButtonState extends State<_TitleBarButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final bg = _hovered
        ? (widget.isClose
            ? scheme.error
            : scheme.onSurface.withValues(alpha: 0.08))
        : Colors.transparent;
    final fg = _hovered && widget.isClose
        ? scheme.onError
        : scheme.onSurfaceVariant;
    return Tooltip(
      message: widget.tooltip,
      waitDuration: const Duration(milliseconds: 500),
      child: MouseRegion(
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onPressed,
          child: Container(
            width: 44,
            height: 40,
            color: bg,
            alignment: Alignment.center,
            child: Icon(widget.icon, size: widget.iconSize, color: fg),
          ),
        ),
      ),
    );
  }
}

class _CurrentPhaseCard extends StatelessWidget {
  const _CurrentPhaseCard(
      {required this.label, required this.busy, required this.error});

  final String label;
  final bool busy;
  final String error;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          children: [
            SizedBox(
              width: 26,
              height: 26,
              child: busy
                  ? CircularProgressIndicator(
                      strokeWidth: 2.6, color: scheme.primary)
                  : Icon(
                      error.isNotEmpty
                          ? Icons.error_outline
                          : Icons.check_circle_outline,
                      color: error.isNotEmpty ? scheme.error : scheme.primary),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Text(
                label.isEmpty ? 'Ready - press Start to begin.' : label,
                style: TextStyle(
                  fontWeight: FontWeight.w600,
                  color: error.isNotEmpty ? scheme.error : scheme.onSurface,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _StartCard extends StatelessWidget {
  const _StartCard({
    required this.onStart,
    required this.onSupportPack,
    required this.onFetchAdb,
  });

  final VoidCallback onStart;
  final VoidCallback onSupportPack;
  final VoidCallback onFetchAdb;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          FilledButton.icon(
            onPressed: onStart,
            icon: const Icon(Icons.play_arrow),
            label: const Text('Start'),
            style: FilledButton.styleFrom(minimumSize: const Size(180, 52)),
          ),
          const SizedBox(height: 12),
          OutlinedButton.icon(
            onPressed: onSupportPack,
            icon: const Icon(Icons.support_agent),
            label: const Text('Create support pack (PR)'),
          ),
          const SizedBox(height: 8),
          TextButton.icon(
            onPressed: onFetchAdb,
            icon: const Icon(Icons.download),
            label: const Text('Get adb'),
          ),
        ],
      ),
    );
  }
}

class _StepTile extends StatelessWidget {
  const _StepTile({required this.state});

  final _StepState state;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final (IconData icon, Color color) = switch (state.status) {
      StepStatus.pending => (Icons.circle_outlined, scheme.outlineVariant),
      StepStatus.active => (Icons.hourglass_top, scheme.primary),
      StepStatus.done => (Icons.check_circle, scheme.primary),
      StepStatus.error => (Icons.error_outline, scheme.error),
    };
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: ListTile(
        leading: Icon(icon, color: color),
        title: Text(
          state.label.isEmpty ? state.detail : state.label,
          style: const TextStyle(fontWeight: FontWeight.w600),
        ),
        subtitle: state.detail.isNotEmpty && state.detail != state.label
            ? Text(state.detail, style: const TextStyle(fontSize: 12))
            : null,
      ),
    );
  }
}

class _SupportDumpCard extends StatelessWidget {
  const _SupportDumpCard({required this.report, required this.onRestart});

  final Map<String, dynamic> report;
  final VoidCallback onRestart;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final dir = report['dir'] as String? ?? '';
    final files = (report['files'] as List? ?? []);
    final notes = (report['notes'] as List? ?? []);
    final rootStatus = report['root_status'] as String? ?? '';
    return Card(
      color: scheme.primaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.support_agent,
                    color: scheme.onPrimaryContainer, size: 34),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    'Support dump saved',
                    style: TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 16,
                      color: scheme.onPrimaryContainer,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text('Root status: $rootStatus',
                style: TextStyle(color: scheme.onPrimaryContainer)),
            if (files.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text('Files:',
                  style: TextStyle(color: scheme.onPrimaryContainer)),
              for (final f in files.take(6))
                Text('  • ${f['name']} (${f['sha256']})',
                    style: TextStyle(
                        color: scheme.onPrimaryContainer, fontSize: 12)),
            ],
            if (notes.isNotEmpty) ...[
              const SizedBox(height: 6),
              for (final n in notes)
                Text('• $n',
                    style: TextStyle(
                        color: scheme.onPrimaryContainer, fontSize: 12)),
            ],
            const SizedBox(height: 10),
            Text(
              'Open an issue at github.com/Redminote11tech/honor-mtk-unlocker '
              'and attach the whole folder:',
              style: TextStyle(color: scheme.onPrimaryContainer),
            ),
            Text(dir,
                style: TextStyle(
                    color: scheme.onPrimaryContainer,
                    fontWeight: FontWeight.w600)),
            const SizedBox(height: 14),
            OutlinedButton(
                onPressed: onRestart, child: const Text('Start over')),
          ],
        ),
      ),
    );
  }
}

class _DoneCard extends StatelessWidget {
  const _DoneCard({required this.report, required this.onRestart});

  final Map<String, dynamic> report;
  final VoidCallback onRestart;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final writes = (report['writes'] as List? ?? []);
    final backups = (report['backups'] as List? ?? []);
    final fastbootSteps = (report['fastboot_steps'] as List? ?? []);
    return Card(
      color: scheme.primaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.restart_alt_rounded,
                    color: scheme.onPrimaryContainer, size: 34),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(
                    fastbootSteps.isNotEmpty
                        ? 'Finish in Fastboot (active slot was UFS write-protected)'
                        : 'Reboot your device for unlock to take place',
                    style: TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 16,
                      color: scheme.onPrimaryContainer,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text('Written: ${writes.join(', ')}',
                style: TextStyle(color: scheme.onPrimaryContainer)),
            if (fastbootSteps.isNotEmpty) ...[
              const SizedBox(height: 10),
              Text(
                'The inactive slot was patched and set active via verified AIDL '
                'IBootControl. Run these commands in a terminal to finish '
                'unlocking your main slot (does not wipe userdata):',
                style: TextStyle(color: scheme.onPrimaryContainer),
              ),
              const SizedBox(height: 8),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: scheme.surface,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: SelectableText(
                  fastbootSteps.join('\n'),
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: scheme.onSurface,
                  ),
                ),
              ),
              const SizedBox(height: 10),
            ],
            Text('Backups (restore if anything fails):',
                style: TextStyle(color: scheme.onPrimaryContainer)),
            for (final b in backups.take(5))
              Text('  • $b',
                  style: TextStyle(
                      color: scheme.onPrimaryContainer, fontSize: 12)),
            const SizedBox(height: 12),
            Text(
              'Do NOT update via OTA - it overwrites the LK. Do NOT relock.',
              style: TextStyle(
                  color: scheme.onPrimaryContainer,
                  fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 14),
            OutlinedButton(
              onPressed: onRestart,
              child: const Text('Start over'),
            ),
          ],
        ),
      ),
    );
  }
}

class _TerminalCard extends StatelessWidget {
  const _TerminalCard({
    required this.icon,
    required this.title,
    required this.message,
    required this.onRestart,
  });

  final IconData icon;
  final String title;
  final String message;
  final VoidCallback onRestart;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [
            Icon(icon, size: 44, color: scheme.primary),
            const SizedBox(height: 12),
            Text(title,
                style:
                    const TextStyle(fontWeight: FontWeight.w700, fontSize: 16)),
            const SizedBox(height: 6),
            Text(message, textAlign: TextAlign.center),
            const SizedBox(height: 14),
            OutlinedButton(
                onPressed: onRestart, child: const Text('Start over')),
          ],
        ),
      ),
    );
  }
}

class _NoticeDialog extends StatefulWidget {
  const _NoticeDialog({
    required this.title,
    required this.body,
    required this.okLabel,
    this.cancelLabel,
    this.okAfterSeconds = 0,
  });

  final String title;
  final String body;
  final String okLabel;
  final String? cancelLabel;
  final int okAfterSeconds;

  @override
  State<_NoticeDialog> createState() => _NoticeDialogState();
}

class _NoticeDialogState extends State<_NoticeDialog> {
  int _left = 0;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    if (widget.okAfterSeconds > 0) {
      _left = widget.okAfterSeconds;
      _timer = Timer.periodic(const Duration(seconds: 1), (t) {
        if (!mounted) {
          t.cancel();
          return;
        }
        if (_left <= 1) {
          t.cancel();
        }
        setState(() => _left = _left > 0 ? _left - 1 : 0);
      });
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final enabled = _left == 0;
    return AlertDialog(
      icon: Icon(Icons.info_outline, color: scheme.primary, size: 36),
      title: Text(widget.title),
      content: Text(widget.body),
      actions: [
        if (widget.cancelLabel != null)
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(widget.cancelLabel!),
          ),
        FilledButton(
          onPressed: enabled ? () => Navigator.pop(context, true) : null,
          child: Text(enabled ? widget.okLabel : '${widget.okLabel} ($_left)'),
        ),
      ],
    );
  }
}
