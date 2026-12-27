import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/desktop_home_page.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';

class _Binding extends Fake implements RustdeskImpl {
  final options = <String, String>{};

  // Only the left pane, which is where the ID and the password are.
  @override
  bool isIncomingOnly({dynamic hint}) => true;

  @override
  bool isOutgoingOnly({dynamic hint}) => false;

  @override
  bool isDisableAb({dynamic hint}) => false;

  @override
  bool isDisableAccount({dynamic hint}) => false;

  @override
  bool isDisableGroupPanel({dynamic hint}) => false;

  @override
  String getLocalFlutterOption({required String k, dynamic hint}) => '';

  @override
  bool isCustomClient({dynamic hint}) => false;

  @override
  bool isDisableSettings({dynamic hint}) => false;

  @override
  bool isDisableInstallation({dynamic hint}) => true;

  @override
  Future<bool> isPresetPassword({dynamic hint}) async => false;

  @override
  String mainGetBuildinOption({required String key, dynamic hint}) => '';

  @override
  String mainGetLocalOption({required String key, dynamic hint}) => '';

  @override
  String mainGetCommonSync({required String key, dynamic hint}) => '';

  @override
  String mainGetAppNameSync({dynamic hint}) => 'RustDesk';

  @override
  bool mainCurrentIsWayland({dynamic hint}) => false;

  @override
  bool mainIsLoginWayland({dynamic hint}) => false;

  @override
  bool mainIsCanScreenRecording({required bool prompt, dynamic hint}) => true;

  @override
  bool mainIsProcessTrusted({required bool prompt, dynamic hint}) => true;

  @override
  bool mainIsCanInputMonitoring({required bool prompt, dynamic hint}) => true;

  @override
  bool mainIsInstalledDaemon({required bool prompt, dynamic hint}) => true;

  @override
  bool mainIsInstalled({dynamic hint}) => true;

  @override
  bool mainIsInstalledLowerVersion({dynamic hint}) => false;

  @override
  Future<String> mainGetMyId({dynamic hint}) async => '123456789';

  @override
  Future<String> mainGetError({dynamic hint}) async => '';

  @override
  Future<String> mainGetTemporaryPassword({dynamic hint}) async => 'abc123';

  @override
  Future<bool> mainIsUsingPublicServer({dynamic hint}) async => false;

  @override
  Future<String> mainGetConnectStatus({dynamic hint}) async =>
      jsonEncode({'status_num': 0, 'video_conn_count': 0});

  @override
  String translate(
          {required String name, required String locale, dynamic hint}) =>
      name;

  @override
  String mainGetOptionSync({required String key, dynamic hint}) =>
      options[key] ?? '';

  @override
  Future<String> mainGetOption({required String key, dynamic hint}) async =>
      options[key] ?? '';
}

void main() {
  final binding = _Binding();

  setUpAll(() async {
    isTest = true;
    platformFFI.setBindingForTesting(binding);
    await initGlobalFFI();
    Get.put(DesktopTabController(tabType: DesktopTabType.main));
  });

  testWidgets('home page shows no ID while only direct IP access is accepted',
      (tester) async {
    Future<void> set(Map<String, String> options) async {
      binding.options
        ..clear()
        ..addAll(options);
      gFFI.serverModel.updatePasswordModel();
      // The options are polled once a second.
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
    }

    await tester
        .pumpWidget(const MaterialApp(home: Scaffold(body: DesktopHomePage())));

    for (var i = 0; i < 3; i++) {
      await set({});
      expect(find.text('ID'), findsOneWidget);
      expect(find.text('desk_tip'), findsOneWidget);
      expect(find.text('One-time Password'), findsOneWidget);
      expect(find.text('Direct IP access only'), findsNothing);

      // The one-time password still opens a direct IP connection, so it stays.
      await set({kOptionAllowOnlyDirectAccess: 'Y'});
      expect(find.text('ID'), findsNothing);
      expect(find.text('desk_tip'), findsNothing);
      expect(find.text('One-time Password'), findsOneWidget);
      // In place of the ID, and in the status line.
      expect(find.text('Direct IP access only'), findsNWidgets(2));
      expect(find.byIcon(Icons.more_vert_outlined), findsOneWidget);
    }

    await set({
      kOptionAllowOnlyDirectAccess: 'Y',
      kOptionVerificationMethod: kUsePermanentPassword,
    });
    expect(find.text('One-time Password'), findsNothing);

    await tester.pumpWidget(const SizedBox());
  });
}
