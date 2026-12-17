# Demo Group

`GET /std/demo/group` shows the current component and calls `GET /std/demo/message/info` once. The local host selects a compatible message using `^0.3.8`. The response contains both actual versions. The `/info` handler returns only its own compiled version, so the call terminates.

This read-only example uses no chat data or storage. Install both base packages together. Afterwards you can update either one without changing the other.
