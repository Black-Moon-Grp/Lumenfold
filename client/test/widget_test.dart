import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:lumenfold/main.dart';

void main() {
  testWidgets('login explains that exits are aliases', (tester) async {
    await tester.pumpWidget(MaterialApp(home: LoginScreen(onSaved: (_) {})));
    expect(find.text('Lumenfold'), findsOneWidget);
    expect(find.textContaining('alias'), findsOneWidget);
    expect(find.text('Connect'), findsOneWidget);
  });
}
