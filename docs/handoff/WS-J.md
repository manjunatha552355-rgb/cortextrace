# WS-J handoff
Done: item 33 framework, 94 runnable scenarios + 4 pending (M8), scorecard, fuzzing, findings fixed (WSJ-5 to WSJ-12). M7 scenarios RT-SEC-03 and RT-DET-01 enabled.
Next: after the M8 merge delete `pending:` in tests/redteam/scenarios/sensor-m8.ts (RT-SEN-03, RT-SEN-04 enable as is; RT-FLT-04 needs CT_SENSOR_UNINSTALLER; RT-FLT-06 needs the hooks_removed emitter, see WSJ-13); rerun `npm run redteam`.
