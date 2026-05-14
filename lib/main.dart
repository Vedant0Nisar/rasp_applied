import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:freerasp/freerasp.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // === 1) Configure freeRASP ===
  // Replace everything in ALL_CAPS with your real values.
  final config = TalsecConfig(
    androidConfig: AndroidConfig(
      packageName: 'com.example.rasp_applied', // e.g., com.example.app
      signingCertHashes: [
        // Add your Release signing cert hash here (Base64). You may include Debug for local tests.
        'GH7PfgtNDXPRgjhScdc+hWPwfocdsMD3cQkUkO2h1dU=', // Debug cert
        // 'BASE64_SHA256_CERT_HASH_2',
      ],
      supportedStores: [
        // If you also publish outside Play Store, add store package names (Samsung, etc.)
        // 'com.sec.android.app.samsungapps',"
        'adb', // Google Play
      ],
      // Optional: Android-only Malware detection config (example)
      malwareConfig: MalwareConfig(
        blacklistedPackageNames: ['com.bad.malware'],
        blacklistedHashes: ['GH7PfgtNDXPRgjhScdc+hWPwfocdsMD3cQkUkO2h1dU='],
        suspiciousPermissions: [
          // Any app on device with these sets triggers a detection
          ['android.permission.READ_SMS', 'android.permission.SEND_SMS'],
        ],
        whitelistedInstallationSources: ['com.android.vending'],
      ),
    ),
    // iosConfig: IOSConfig(
    //   bundleIds: ['YOUR_IOS_BUNDLE_ID'], // e.g., com.example.app
    //   teamId: 'YOUR_APPLE_TEAM_ID',
    // ),
    watcherMail: 'vedantnisar786@gmail.com',
    // In dev you likely want Dev mode; in prod, set true. kReleaseMode auto-matches your build.
    isProd: true,
  );

  // === 2) Attach all threat callbacks ===
  final threatCenter = ThreatCenter();
  final callback = ThreatCallback(
    onPrivilegedAccess: () =>
        threatCenter.onThreat('Privileged access (root/jailbreak)'),
    onDebug: () => threatCenter.onThreat('Debugger attached'),
    onSimulator: () => threatCenter.onThreat('Emulator/Simulator'),
    onAppIntegrity: () => threatCenter.onThreat('App integrity / tamper'),
    onUnofficialStore: () => threatCenter.onThreat('Unofficial store install'),
    onHooks: () => threatCenter.onThreat('Hooking framework'),
    onDeviceBinding: () => threatCenter.onThreat('Device binding change'),
    onDeviceID: () => threatCenter.onThreat('Device ID change'),
    onPasscode: () => threatCenter.onThreat('No passcode set (iOS)'),
    onSecureHardwareNotAvailable: () =>
        threatCenter.onThreat('Secure hardware not available'),
    onObfuscationIssues: () =>
        threatCenter.onThreat('Obfuscation issues (Android)'),
    onDevMode: () => threatCenter.onThreat('Developer mode enabled (Android)'),
    onADBEnabled: () => threatCenter.onThreat('USB debugging enabled (ADB)'),
    onSystemVPN: () => threatCenter.onThreat('System VPN active'),
    onScreenshot: () => threatCenter.onThreat('Screenshot captured'),
    onScreenRecording: () => threatCenter.onThreat('Screen recording active'),
    onMultiInstance: () =>
        threatCenter.onThreat('Multi-instance detected (Android)'),
  );
  Talsec.instance.attachListener(callback);

  // === 3) Start the SDK ===
  await Talsec.instance.start(config);

  runApp(ThreatApp(threatCenter: threatCenter));
}

/// Keeps current threats + event stream for the UI.
class ThreatCenter {
  final ValueNotifier<Set<String>> active = ValueNotifier(<String>{});
  final StreamController<String> events = StreamController.broadcast();

  void onThreat(String name) {
    active.value = {...active.value, name};
    events.add(name);
  }

  void clear() => active.value = <String>{};
}

class ThreatApp extends StatefulWidget {
  final ThreatCenter threatCenter;
  const ThreatApp({super.key, required this.threatCenter});

  @override
  State<ThreatApp> createState() => _ThreatAppState();
}

class _ThreatAppState extends State<ThreatApp> {
  late final StreamSubscription<String> _sub;
  bool _blockingCapture = false;
  bool _blockRequested = false;

  @override
  void initState() {
    super.initState();
    _sub = widget.threatCenter.events.stream.listen(_showAlert);
  }

  @override
  void dispose() {
    _sub.cancel();
    super.dispose();
  }

  Future<void> _toggleCaptureBlock(bool enable) async {
    setState(() => _blockRequested = true);
    try {
      await Talsec.instance.blockScreenCapture(enabled: enable);
      final blocked = await Talsec.instance.isScreenCaptureBlocked();
      setState(() {
        _blockingCapture = blocked;
      });
    } finally {
      setState(() => _blockRequested = false);
    }
  }

  void _showAlert(String threat) {
    final ctx = navigatorKey.currentContext;
    if (ctx == null) return;
    ScaffoldMessenger.of(ctx).showSnackBar(
      SnackBar(content: Text('⚠️ Threat detected: $threat')),
    );

    // Example strong reaction for high-severity threats:
    if (threat.contains('root') ||
        threat.contains('jailbreak') ||
        threat.contains('Hooking') ||
        threat.contains('App integrity')) {
      showDialog(
        context: ctx,
        barrierDismissible: false,
        builder: (_) => AlertDialog(
          title: const Text('Security Risk'),
          content:
              Text('Detected: $threat.\nFor your safety, the app will close.'),
          actions: [
            TextButton(
              onPressed: () {
                // Exit app. You might prefer to wipe sensitive state and route to a blocked screen.
                Navigator.of(ctx).pop();
              },
              child: const Text('OK'),
            ),
          ],
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: navigatorKey,
      home: Scaffold(
        appBar: AppBar(title: const Text('RASP Threat Center (Talsec)')),
        body: ValueListenableBuilder<Set<String>>(
          valueListenable: widget.threatCenter.active,
          builder: (context, threats, _) {
            final anyActive = threats.isNotEmpty;
            final allThreats = <String>[
              'Privileged access (root/jailbreak)',
              'Debugger attached',
              'Emulator/Simulator',
              'App integrity / tamper',
              'Unofficial store install',
              'Hooking framework',
              'Device binding change',
              'Device ID change',
              'No passcode set (iOS)',
              'Secure hardware not available',
              'Obfuscation issues (Android)',
              'Developer mode enabled (Android)',
              'USB debugging enabled (ADB)',
              'System VPN active',
              'Screenshot captured',
              'Screen recording active',
              'Multi-instance detected (Android)',
            ];

            return Column(
              children: [
                if (anyActive)
                  MaterialBanner(
                    content: Text(
                      'Security alerts active: ${threats.length}\n'
                      '${threats.join(" • ")}',
                    ),
                    actions: [
                      TextButton(
                        onPressed: widget.threatCenter.clear,
                        child: const Text('Dismiss'),
                      ),
                    ],
                  ),
                ListTile(
                  title: const Text('Block screen capture (active protection)'),
                  subtitle: Text(_blockingCapture
                      ? 'Capture is currently blocked'
                      : 'Capture is allowed'),
                  trailing: Switch.adaptive(
                    value: _blockingCapture,
                    onChanged: _blockRequested ? null : _toggleCaptureBlock,
                  ),
                ),
                const Divider(),
                Expanded(
                  child: ListView.separated(
                    itemCount: allThreats.length,
                    separatorBuilder: (_, __) => const Divider(height: 1),
                    itemBuilder: (_, i) {
                      final name = allThreats[i];
                      final active = threats.contains(name);
                      return ListTile(
                        title: Text(name),
                        leading: Icon(
                          active ? Icons.error : Icons.check_circle,
                        ),
                        trailing: Text(active ? 'DETECTED' : 'OK'),
                      );
                    },
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

final navigatorKey = GlobalKey<NavigatorState>();
