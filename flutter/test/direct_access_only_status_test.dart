import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/pages/connection_page.dart';
import 'package:flutter_hbb/generated_bridge.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:get/get.dart';

class _Binding extends Fake implements RustdeskImpl {
  final options = <String, String>{};

  @override
  String translate(
          {required String name, required String locale, dynamic hint}) =>
      name;

  @override
  bool isIncomingOnly({dynamic hint}) => false;

  @override
  String mainGetLocalOption({required String key, dynamic hint}) => '';

  @override
  String mainGetOptionSync({required String key, dynamic hint}) =>
      options[key] ?? '';

  // What the core reports while it is registered with no server.
  @override
  Future<String> mainGetConnectStatus({dynamic hint}) async =>
      jsonEncode({'status_num': 0, 'video_conn_count': 0});

  @override
  Future<bool> mainIsUsingPublicServer({dynamic hint}) async => true;
}

void main() {
  const directOnly = 'Direct IP access only';
  final binding = _Binding();

  setUpAll(() {
    isTest = true;
    platformFFI.setBindingForTesting(binding);
    Get.put<RxBool>(false.obs, tag: 'stop-service');
  });

  testWidgets('status line follows the direct access only option',
      (tester) async {
    Future<void> set(Map<String, String> options) async {
      binding.options
        ..clear()
        ..addAll(options);
      // The status is polled once a second.
      await tester.pump(const Duration(seconds: 1));
      await tester.pump();
    }

    await tester.pumpWidget(
        const MaterialApp(home: Scaffold(body: OnlineStatusWidget())));

    for (var i = 0; i < 3; i++) {
      await set({kOptionDirectServer: 'Y'});
      expect(find.text(directOnly), findsNothing);
      expect(find.text('connecting_status'), findsOneWidget);
      expect(stateGlobal.svcStatus.value, SvcStatus.connecting);

      await set({kOptionDirectServer: 'Y', kOptionAllowOnlyDirectAccess: 'Y'});
      expect(find.text(directOnly), findsOneWidget);
      expect(find.text('connecting_status'), findsNothing);
      expect(stateGlobal.svcStatus.value, SvcStatus.ready);
    }

    // Without direct IP access nobody can connect, so it must not look ready.
    await set({kOptionAllowOnlyDirectAccess: 'Y'});
    expect(find.text(directOnly), findsOneWidget);
    expect(stateGlobal.svcStatus.value, SvcStatus.notReady);

    await tester.pumpWidget(const SizedBox());
  });
}
