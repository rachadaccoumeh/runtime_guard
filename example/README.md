# runtime_guard example

Shows the result of each check live. Select the action of each check, turn "Enforce actions" on,
and see the block screen or the close action on a real device.

```sh
flutter run
flutter test integration_test/plugin_integration_test.dart -d <device>   # prints one result for each check
```

The other files in `integration_test` are lab tests that need their own setup: some must fail or end the app
without it. See the comment at the start of each file and the Development part of the main README.
