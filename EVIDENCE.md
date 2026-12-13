# Appendix A: Queries and results

Every query was run in Microsoft Sentinel against the **LAW-HuntPractice** workspace. All times are UTC. Portal grids show local time (EDT, UTC-4), so the queries format times in UTC themselves.

Each entry has the purpose, the KQL (also saved as a `.kql` file in [`queries/`](queries/)), and the screenshot of its result.

> **Tip:** these tables store ingestion time in `TimeGenerated`. Filter on `OriginalTime`, or a portal query returns nothing.

[Back to the report](README.md)

| ID | Question |
|---|---|
| [A-1](#a-01) | The six PW-LARK alerts before any outside request |
| [A-2](#a-02) | Azure activity behind them |
| [A-3](#a-03) | Every Run Command start that night, including the two Flowise restarts |
| [A-4](#a-04) | Run Command scripts and the postgres checks on both hosts |
| [A-5](#a-05) | The sysstat chain behind PW-LARK-0009 |
| [A-6](#a-06) | The file-delete event itself |
| [A-7](#a-07) | What really wrote to .ssh at 02:14:01 (PW-LARK-0006) |
| [A-8](#a-08) | Successful reset steps per external address |
| [A-9](#a-09) | One takeover cycle in full |
| [A-10](#a-10) | Which account Flowise looked up during the resets (36 lookups of d.okafor, 22:33:09 to 22:47:31) |
| [A-11](#a-11) | The exploit request against shell #1 |
| [A-12](#a-12) | CustomMCP results per caller for the week |
| [A-13](#a-13) | Name-based parent view (the first, wrong approach) |
| [A-14](#a-14) | PID-based view: both Flowise processes and both shells |
| [A-15](#a-15) | The Python upgrade to an interactive bash |
| [A-16](#a-16) | Flowise's environment read for secrets |
| [A-17](#a-17) | sudo for node as root, and the NODE_PATH refusal |
| [A-18](#a-18) | Every sudo command on lk-flow01 for the week; the one line holding the flowise_admin password in clear text is withheld by the query itself |
| [A-19](#a-19) | The search for pg and the root connection to 5432 |
| [A-20](#a-20) | The credential-table query paired across hosts |
| [A-21](#a-21) | SSH logins on lk-flow01 by key |
| [A-22](#a-22) | SFTP upload and launch of the implant |
| [A-23](#a-23) | Every lk-flow01 process that talked to 193.29.13.179 |
| [A-24](#a-24) | Beacon statistics for the relaunched implant |
| [A-25](#a-25) | Beacon gap distribution: two groups near 25 s and 35 s, 85 sub-second double connects |
| [A-26](#a-26) | Defender's Sliver alerts and their scan start times |
| [A-27](#a-27) | SSH on lk-pg01 |
| [A-28](#a-28) | The 22:00 probe of lk-pg01's SSH port |
| [A-29](#a-29) | Implant launches on lk-pg01 |
| [A-30](#a-30) | Connections to port 1234 on both hosts |
| [A-31](#a-31) | The CSV file creation |
| [A-32](#a-32) | app_reader authentication by access-rule line |
| [A-33](#a-33) | Which host each rule line is |
| [A-34](#a-34) | Reads of caldermoor.env and the storage requests after them |
| [A-35](#a-35) | The missing parents of the 01:56 read |
| [A-36](#a-36) | Time from the root read to the first external use of the key |
| [A-37](#a-37) | Every storage caller for the week |
| [A-38](#a-38) | Attacker files against document-checker files |
| [A-39](#a-39) | Which key signs each client |
| [A-40](#a-40) | The document checker's own runs: root, curl, output to /dev/null, every day |
| [A-41](#a-41) | The crontab change, relaunch and reboot-time cron run |
| [A-42](#a-42) | The lk-pg01 implant's network events after its file was deleted |
| [A-43](#a-43) | The history wipe |
| [A-44](#a-44) | Bracketed-paste artefacts across the week |
| [A-45](#a-45) | The real parent of each PW-LARK-0001 alert |
| [A-46](#a-46) | The chat_flow read, the failed chat_message count and the five flowise_admin refusals, 01:59 to 02:35 |
| [A-47](#a-47) | Every database write in the window, by role and verb |

---

<a id="a-01"></a>
### A-1 · The six PW-LARK alerts before any outside request

File: [`queries/A-01.kql`](queries/A-01.kql)

```kql
LarkfieldSecurityAlert_CL
| where OriginalTime between (datetime(2026-10-22 21:24) .. datetime(2026-10-22 21:33))
| where AlertName startswith "PW-LARK"
| extend UTC = format_datetime(OriginalTime, "yyyy-MM-dd HH:mm:ss")
| mv-apply e = todynamic(Entities) on (summarize Hosts = make_set_if(tostring(e.HostName), isnotempty(e.HostName)),
           Accounts = make_set_if(tostring(e.Name), tostring(e.Type) == "account"))
| project UTC, AlertName, Sev = AlertSeverity, Hosts, Accounts
```

![A-1: PW-LARK alerts, 21:24 to 21:31.](screenshots/A-01.png)

*A-1: PW-LARK alerts, 21:24 to 21:31.*

---

<a id="a-02"></a>
### A-2 · Azure activity behind them

File: [`queries/A-02.kql`](queries/A-02.kql)

```kql
LarkfieldAzureActivity_CL
| where OriginalTime between (datetime(2026-10-22 21:00) .. datetime(2026-10-22 21:35))
| project OriginalTime, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, ResourceId, CorrelationId
```

![A-2: it.admin starts Run Command on both hosts. The grid's 5:17 PM EDT is 21:17 UTC.](screenshots/A-02.png)

*A-2: it.admin starts Run Command on both hosts. The grid's 5:17 PM EDT is 21:17 UTC.*

---

<a id="a-03"></a>
### A-3 · Every Run Command start that night, including the two Flowise restarts

File: [`queries/A-03.kql`](queries/A-03.kql)

```kql
LarkfieldAzureActivity_CL
| where OriginalTime between (datetime(2026-10-22 21:00) .. datetime(2026-10-23 04:00))
| where ActivityStatusValue == "Start" and OperationNameValue has "RUNCOMMAND"
| project UTC = format_datetime(OriginalTime, "yyyy-MM-dd HH:mm:ss"), Caller, CallerIpAddress, VM = tostring(split(ResourceId, "/")[-1])
| order by UTC asc
```

![A-3: six Run Command starts by it.admin@larkfield.local from 51.140.214.67, five on lk-flow01 and one on lk-pg01 (UTC).](screenshots/A-03.png)

*A-3: six Run Command starts by it.admin@larkfield.local from 51.140.214.67, five on lk-flow01 and one on lk-pg01 (UTC).*

---

<a id="a-04"></a>
### A-4 · Run Command scripts and the postgres checks on both hosts

File: [`queries/A-04.kql`](queries/A-04.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-22 21:17) .. datetime(2026-10-22 21:19)) and EventID == 1
| where CommandLine startswith "/bin/sh /var/lib/waagent/run-command/download/" or CommandLine startswith "su - postgres -c"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss"), Computer, User, Cmd = substring(CommandLine, 0, 100)
```

![A-4: Run Command scripts and the postgres checks behind the alerts.](screenshots/A-04.png)

*A-4: Run Command scripts and the postgres checks behind the alerts.*

---

<a id="a-05"></a>
### A-5 · The sysstat chain behind PW-LARK-0009

File: [`queries/A-05.kql`](queries/A-05.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-23 00:07:00) .. datetime(2026-10-23 00:07:05))
| where Computer == "lk-pg01" and EventID == 1 and CommandLine has_any ("sa2", "find /var/log/sysstat", "xargs rm", "rm -f")
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), ProcessId, ParentProcessId, User, CommandLine
```

![A-5: sa2 to find to xargs to rm, deleting /var/log/sysstat/sa14 at 00:07:04.](screenshots/A-05.png)

*A-5: sa2 to find to xargs to rm, deleting /var/log/sysstat/sa14 at 00:07:04.*

---

<a id="a-06"></a>
### A-6 · The file-delete event itself

File: [`queries/A-06.kql`](queries/A-06.kql)

```kql
LarkfieldSysmonFile_CL
| where OriginalTime between (datetime(2026-10-23 00:00) .. datetime(2026-10-23 00:30))
| where Computer == "lk-pg01" and EventID == 23 and TargetFilename has "/var/log"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), ProcessId, Image, TargetFilename
```

![A-6: rm deletes /var/log/sysstat/sa14 at 00:07:04.390.](screenshots/A-06.png)

*A-6: rm deletes /var/log/sysstat/sa14 at 00:07:04.390.*

---

<a id="a-07"></a>
### A-7 · What really wrote to .ssh at 02:14:01 (PW-LARK-0006)

File: [`queries/A-07.kql`](queries/A-07.kql)

```kql
union (LarkfieldSysmonProcess_CL
  | where OriginalTime between (datetime(2026-10-23 02:13:58) .. datetime(2026-10-23 02:14:02)) and Computer == "lk-pg01" and EventID == 1
  | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), EID = "1", User, ProcessId, ParentProcessId, Detail = substring(CommandLine, 0, 110)),
 (LarkfieldSysmonFile_CL
  | where OriginalTime between (datetime(2026-10-23 02:14:00) .. datetime(2026-10-23 02:14:02)) and Computer == "lk-pg01"
  | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), EID = tostring(EventID), User, ProcessId, ParentProcessId = "",
            Detail = strcat(Image, " -> ", TargetFilename))
| order by UTC asc
```

![A-7: ssh, a child of scp, creates known_hosts at 02:14:01.](screenshots/A-07.png)

*A-7: ssh, a child of scp, creates known_hosts at 02:14:01.*

---

<a id="a-08"></a>
### A-8 · Successful reset steps per external address

File: [`queries/A-08.kql`](queries/A-08.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and SyslogMessage startswith "nginx:"
| parse SyslogMessage with "nginx: " ip " " * " " * " [" * "] \"" method " " path " " * "\" " status:int " " *
| where not(ipv4_is_private(ip)) and path has_any ("forgot-password", "reset-password", "auth/login", "customMCP")
| summarize ForgotOK = countif(path has "forgot-password" and status == 201), ResetOK = countif(path has "reset-password" and status == 201),
            LoginOK = countif(path has "auth/login" and status == 200), Failed = countif(status >= 400) by ip
```

![A-8: Only 45.207.216.55 completed the reset flow.](screenshots/A-08.png)

*A-8: Only 45.207.216.55 completed the reset flow.*

---

<a id="a-09"></a>
### A-9 · One takeover cycle in full

File: [`queries/A-09.kql`](queries/A-09.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-22 22:33:09) .. datetime(2026-10-22 22:33:11)) and SyslogMessage startswith "nginx: 45.207.216.55"
| parse SyslogMessage with "nginx: " ip " " * " " * " [" * "] \"" method " " path " " * "\" " status:int " " bytes:long " \"" * "\" \"" ua "\"" *
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), ip, method, path, status, bytes, ua
```

![A-9: Forgot, reset and login in 0.23 s, then a CustomMCP call that is still refused (401).](screenshots/A-09.png)

*A-9: Forgot, reset and login in 0.23 s, then a CustomMCP call that is still refused (401).*

---

<a id="a-10"></a>
### A-10 · Which account Flowise looked up during the resets (36 lookups of d.okafor, 22:33:09 to 22:47:31)

File: [`queries/A-10.kql`](queries/A-10.kql)

```kql
LarkfieldPostgres_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where RawData has "parameters:" and RawData has "@larkfield.local"
| extend Account = extract(@"= '([^']+@larkfield\.local)'", 1, RawData)
| where isnotempty(Account)
| summarize Lookups = count(), FirstUTC = format_datetime(min(OriginalTime), "yyyy-MM-dd HH:mm:ss"), LastUTC = format_datetime(max(OriginalTime), "yyyy-MM-dd HH:mm:ss"), Days = dcount(bin(OriginalTime, 1d)) by Account
```

![A-10: d.okafor looked up 36 times on one day, 22:33:09 to 22:47:31; s.whitlock 16 times across 6 days of normal use.](screenshots/A-10.png)

*A-10: d.okafor looked up 36 times on one day, 22:33:09 to 22:47:31; s.whitlock 16 times across 6 days of normal use.*

---

<a id="a-11"></a>
### A-11 · The exploit request against shell #1

File: [`queries/A-11.kql`](queries/A-11.kql)

```kql
union (LarkfieldSyslog_CL | where OriginalTime between (datetime(2026-10-22 22:52:40) .. datetime(2026-10-22 22:52:50)) and SyslogMessage has "customMCP"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "nginx", Detail = substring(SyslogMessage, 7, 110)),
      (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 22:52:39) .. datetime(2026-10-22 22:52:40))
        | where Computer == "lk-flow01" and EventID == 1 and (ParentImage == "/usr/bin/node" or Image == "/usr/bin/nc.openbsd")
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "sysmon", Detail = strcat(ParentImage, " -> ", substring(CommandLine, 0, 90)))
| order by UTC asc
```

![A-11: node starts the shell at 22:52:39; nc connects; nginx logs 499 at 22:52:49.](screenshots/A-11.png)

*A-11: node starts the shell at 22:52:39; nc connects; nginx logs 499 at 22:52:49.*

---

<a id="a-12"></a>
### A-12 · CustomMCP results per caller for the week

File: [`queries/A-12.kql`](queries/A-12.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and SyslogMessage has "node-load-method/customMCP"
| parse SyslogMessage with "nginx: " ip " " * "\" " status:int " " bytes:long " " *
| summarize Calls = count(), Got401 = countif(status == 401), Other = countif(status != 401), OtherCodes = make_set_if(status, status != 401) by ip
```

![A-12: Only 401 or 499 for every caller.](screenshots/A-12.png)

*A-12: Only 401 or 499 for every caller.*

---

<a id="a-13"></a>
### A-13 · Name-based parent view (the first, wrong approach)

File: [`queries/A-13.kql`](queries/A-13.kql)

```kql
union (LarkfieldSyslog_CL | where OriginalTime between (datetime(2026-10-22 22:00) .. datetime(2026-10-23 04:00))
        | where SyslogMessage startswith "nginx: 45.207.216.55" and SyslogMessage has "customMCP" and SyslogMessage has "\" 499 "
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss"), Src = "nginx 499", Detail = "POST /api/v1/node-load-method/customMCP"),
      (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 22:00) .. datetime(2026-10-23 04:00))
        | where Computer == "lk-flow01" and EventID == 1 and ParentImage == "/usr/bin/node"
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss"), Src = "node child (shell)", Detail = strcat("sh -i | ", extract(@"(nc \S+ \d+)", 1, CommandLine)))
| order by UTC asc
```

![A-13: Five 499s, but only shell #1 shows because shell #2 lost its parent name.](screenshots/A-13.png)

*A-13: Five 499s, but only shell #1 shows because shell #2 lost its parent name.*

---

<a id="a-14"></a>
### A-14 · PID-based view: both Flowise processes and both shells

File: [`queries/A-14.kql`](queries/A-14.kql)

```kql
union (LarkfieldSysmonNetwork_CL | where OriginalTime between (datetime(2026-10-22 22:00) .. datetime(2026-10-23 04:00))
        | where DestinationIp == "193.29.13.179" and tostring(DestinationPort) == "9001"
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Src = "EID3 connect", PID = tostring(ProcessId), PPID = "",
                   Detail = strcat(Image, " :", SourcePort, " -> 193.29.13.179:9001")),
      (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 22:00) .. datetime(2026-10-23 04:00))
        | where Computer == "lk-flow01" and EventID == 1
        | where CommandLine startswith "/bin/sh -c rm /tmp/f" or CommandLine == "node /usr/bin/flowise start"
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Src = "EID1 process", PID = tostring(ProcessId),
                   PPID = tostring(ParentProcessId), Detail = iff(CommandLine has "mkfifo", "sh -c ... mkfifo ... nc 193.29.13.179 9001", CommandLine))
| order by UTC asc
```

![A-14: Both shells and both connections to port 9001.](screenshots/A-14.png)

*A-14: Both shells and both connections to port 9001.*

---

<a id="a-15"></a>
### A-15 · The Python upgrade to an interactive bash

File: [`queries/A-15.kql`](queries/A-15.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-22 22:52:40) .. datetime(2026-10-22 22:52:45)) and Computer == "lk-flow01" and EventID == 1
| where CommandLine has "b64decode" or CommandLine == "/usr/bin/bash -i"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), PID = ProcessId, PPID = ParentProcessId, Image, CommandLine
```

![A-15: The one-liner and the bash it starts.](screenshots/A-15.png)

*A-15: The one-liner and the bash it starts.*

![A-15: Static decode (From Base64, Zlib Inflate): the shell setting and message types.](screenshots/A-15b.png)

*A-15: Static decode (From Base64, Zlib Inflate): the shell setting and message types.*

---

<a id="a-16"></a>
### A-16 · Flowise's environment read for secrets

File: [`queries/A-16.kql`](queries/A-16.kql)

```kql
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where (OriginalTime between (datetime(2026-10-22 22:46:48) .. datetime(2026-10-22 22:46:49)) and ProcessId == "513067" and Image == "/usr/bin/node")
     or OriginalTime between (datetime(2026-10-22 22:58:03) .. datetime(2026-10-22 22:58:05))
| project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), PID = ProcessId, User, Image, CommandLine
```

![A-16: Process 513067 is Flowise; cat, tr and grep run in the same millisecond.](screenshots/A-16.png)

*A-16: Process 513067 is Flowise; cat, tr and grep run in the same millisecond.*

---

<a id="a-17"></a>
### A-17 · sudo for node as root, and the NODE_PATH refusal

File: [`queries/A-17.kql`](queries/A-17.kql)

```kql
union (LarkfieldSyslog_CL | where OriginalTime between (datetime(2026-10-22 23:06:48) .. datetime(2026-10-22 23:07:18))
        | where Computer == "lk-flow01" and ProcessName =~ "sudo" and SyslogMessage has_any ("COMMAND=", "not allowed")
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "sudo log", User = "", Detail = substring(SyslogMessage, 0, 120)),
      (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 23:06:48) .. datetime(2026-10-22 23:07:18))
        | where Computer == "lk-flow01" and EventID == 1 and CommandLine has "decrypt.js"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "EID1", User, Detail = CommandLine)
| order by UTC asc
```

![A-17: sudo allows node as root; the NODE_PATH retry is refused.](screenshots/A-17.png)

*A-17: sudo allows node as root; the NODE_PATH retry is refused.*

---

<a id="a-18"></a>
### A-18 · Every sudo command on lk-flow01 for the week; the one line holding the flowise_admin password in clear text is withheld by the query itself

File: [`queries/A-18.kql`](queries/A-18.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and Computer == "lk-flow01" and ProcessName =~ "sudo"
| where SyslogMessage has_any ("COMMAND=", "not allowed", "could not identify")
| extend Message = iff(SyslogMessage has "Pool(", "[line withheld: contains the flowise_admin password in clear text]", substring(SyslogMessage, 0, 140))
| project UTC = format_datetime(OriginalTime, "yyyy-MM-dd HH:mm:ss"), Message
| order by UTC asc
```

![A-18: six sudo lines on lk-flow01; the 02:28:18 line is withheld because it holds the flowise_admin password.](screenshots/A-18.png)

*A-18: six sudo lines on lk-flow01; the 02:28:18 line is withheld because it holds the flowise_admin password.*

---

<a id="a-19"></a>
### A-19 · The search for pg and the root connection to 5432

File: [`queries/A-19.kql`](queries/A-19.kql)

```kql
union (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 23:07:15) .. datetime(2026-10-22 23:09:10))
        | where Computer == "lk-flow01" and EventID == 1 and CommandLine has_any ("decrypt.js", "-name pg")
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "EID1 process", User, PID = ProcessId, Detail = CommandLine),
      (LarkfieldSysmonNetwork_CL | where OriginalTime between (datetime(2026-10-22 23:09:08) .. datetime(2026-10-22 23:09:10))
        | where Computer == "lk-flow01" and tostring(DestinationPort) == "5432"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "EID3 network", User, PID = tostring(ProcessId),
                   Detail = strcat(Image, " -> ", DestinationIp, ":", DestinationPort))
| order by UTC asc
```

![A-19: find pg, the successful root run, and its connection to 10.8.0.20:5432.](screenshots/A-19.png)

*A-19: find pg, the successful root run, and its connection to 10.8.0.20:5432.*

---

<a id="a-20"></a>
### A-20 · The credential-table query paired across hosts

File: [`queries/A-20.kql`](queries/A-20.kql)

```kql
union (LarkfieldPostgres_CL | where OriginalTime between (datetime(2026-10-22 23:09:08) .. datetime(2026-10-22 23:09:09)) and Pid == "617656"
        | project UTC = substring(RawData, 11, 12), Host = "lk-pg01", Src = "postgres", Detail = substring(RawData, 24, 110)),
      (LarkfieldSysmonNetwork_CL | where OriginalTime between (datetime(2026-10-22 23:09:08) .. datetime(2026-10-22 23:09:09))
        | where Computer == "lk-flow01" and tostring(DestinationPort) == "5432"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Host = "lk-flow01", Src = "EID3",
                   Detail = strcat(User, " ", Image, " pid ", ProcessId, " :", SourcePort, " -> 10.8.0.20:5432"))
| order by UTC asc
```

![A-20: Matched on source port 58564.](screenshots/A-20.png)

*A-20: Matched on source port 58564.*

---

<a id="a-21"></a>
### A-21 · SSH logins on lk-flow01 by key

File: [`queries/A-21.kql`](queries/A-21.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and Computer == "lk-flow01" and ProcessName =~ "sshd" and SyslogMessage has "Accepted"
| extend Account = extract(@"for (\S+) from", 1, SyslogMessage), SourceIP = extract(@"from (\S+) port", 1, SyslogMessage),
         Fingerprint = extract(@"(SHA256:\S+)", 1, SyslogMessage)
| summarize Logins = count(), First = format_datetime(min(OriginalTime), "MM-dd HH:mm:ss"), Last = format_datetime(max(OriginalTime), "MM-dd HH:mm:ss")
    by Account, SourceIP, Fingerprint
```

![A-21: The attacker's key: five logins from 45.207.216.55.](screenshots/A-21.png)

*A-21: The attacker's key: five logins from 45.207.216.55.*

---

<a id="a-22"></a>
### A-22 · SFTP upload and launch of the implant

File: [`queries/A-22.kql`](queries/A-22.kql)

```kql
union (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-23 01:26) .. datetime(2026-10-23 01:28:18))
        | where Computer == "lk-flow01" and EventID == 1 and (CommandLine has "sftp-server" or Image == "/tmp/flowise-healthcheck")
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = "EID1 process", User, PID = ProcessId, Detail = CommandLine),
      (LarkfieldSysmonFile_CL | where OriginalTime between (datetime(2026-10-23 01:26) .. datetime(2026-10-23 01:28))
        | where Computer == "lk-flow01" and TargetFilename == "/tmp/flowise-healthcheck"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = strcat("EID", EventID, " file"), User, PID = ProcessId,
                   Detail = strcat(Image, " -> ", TargetFilename))
| order by UTC asc
```

![A-22: The second SFTP session writes /tmp/flowise-healthcheck; it runs at 01:28:17.](screenshots/A-22.png)

*A-22: The second SFTP session writes /tmp/flowise-healthcheck; it runs at 01:28:17.*

---

<a id="a-23"></a>
### A-23 · Every lk-flow01 process that talked to 193.29.13.179

File: [`queries/A-23.kql`](queries/A-23.kql)

```kql
LarkfieldSysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-22 21:00) .. datetime(2026-10-26)) and Computer == "lk-flow01" and DestinationIp == "193.29.13.179"
| summarize Connections = count(), First = min(OriginalTime), Last = max(OriginalTime) by PID = ProcessId, Image, User, Port = tostring(DestinationPort)
```

![A-23: Two implant PIDs on 4443, the shells on 9001, and the guest agent's single pair.](screenshots/A-23.png)

*A-23: Two implant PIDs on 4443, the shells on 9001, and the guest agent's single pair.*

---

<a id="a-24"></a>
### A-24 · Beacon statistics for the relaunched implant

File: [`queries/A-24.kql`](queries/A-24.kql)

```kql
let c = LarkfieldSysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-23) .. datetime(2026-10-26)) and Computer == "lk-flow01" and ProcessId == "522978"
| where DestinationIp == "193.29.13.179" and tostring(DestinationPort) == "4443";
let g = c | order by OriginalTime asc | extend Gap = datetime_diff('millisecond', OriginalTime, prev(OriginalTime)) / 1000.0
| where isnotnull(Gap) | summarize MedianGap = round(percentile(Gap, 50), 1), P90Gap = round(percentile(Gap, 90), 1), MaxGap = max(Gap);
c | summarize Connections = count(), First = min(OriginalTime), Last = max(OriginalTime)
| extend SpanSec = round(datetime_diff('millisecond', Last, First) / 1000.0, 1)
| extend AvgSec = round(SpanSec / (Connections - 1), 2)
| extend k = 1 | join kind=inner (g | extend k = 1) on k | project-away k, k1
```

![A-24: 5,904 connections, mean 29.63 s, median 25.5 s.](screenshots/A-24.png)

*A-24: 5,904 connections, mean 29.63 s, median 25.5 s.*

---

<a id="a-25"></a>
### A-25 · Beacon gap distribution: two groups near 25 s and 35 s, 85 sub-second double connects

File: [`queries/A-25.kql`](queries/A-25.kql)

```kql
LarkfieldSysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-23) .. datetime(2026-10-26)) and Computer == "lk-flow01" and ProcessId == "522978" and DestinationIp == "193.29.13.179"
| order by OriginalTime asc
| extend gap = datetime_diff('millisecond', OriginalTime, prev(OriginalTime)) / 1000.0 | where isnotnull(gap)
| summarize n = count() by sec = toint(floor(gap, 1.0)) | where n > 5 | order by sec asc
```

![A-25: beacon gaps cluster at 23 to 25 s and 34 to 36 s, plus 85 sub-second double connects.](screenshots/A-25.png)

*A-25: beacon gaps cluster at 23 to 25 s and 34 to 36 s, plus 85 sub-second double connects.*

---

<a id="a-26"></a>
### A-26 · Defender's Sliver alerts and their scan start times

File: [`queries/A-26.kql`](queries/A-26.kql)

```kql
LarkfieldSecurityAlert_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where AlertName has "Sliver"
| project AlertUTC = format_datetime(OriginalTime, "yyyy-MM-dd HH:mm:ss"), ScanStartUTC = format_datetime(todatetime(StartTime), "yyyy-MM-dd HH:mm:ss"), CompromisedEntity, AlertName
| order by AlertUTC asc
```

![A-26: three Sliver alerts, each raised 1.5 to 4.5 minutes after its scan started.](screenshots/A-26.png)

*A-26: three Sliver alerts, each raised 1.5 to 4.5 minutes after its scan started.*

---

<a id="a-27"></a>
### A-27 · SSH on lk-pg01

File: [`queries/A-27.kql`](queries/A-27.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and Computer == "lk-pg01" and ProcessName =~ "sshd"
| where SyslogMessage has "Accepted" or SyslogMessage has "45.207.216.55"
| extend Account = extract(@"for (\S+) from", 1, SyslogMessage), SourceIP = extract(@"from (\S+) port", 1, SyslogMessage),
          Method = extract(@"Accepted (\S+)", 1, SyslogMessage)
| summarize Events = count(), First = min(OriginalTime), Last = max(OriginalTime), Sample = take_any(substring(SyslogMessage, 0, 90)) by Account, SourceIP, Method
```

![A-27: deploy key logins from 10.8.0.10, 01:35 to 02:19.](screenshots/A-27.png)

*A-27: deploy key logins from 10.8.0.10, 01:35 to 02:19.*

---

<a id="a-28"></a>
### A-28 · The 22:00 probe of lk-pg01's SSH port

File: [`queries/A-28.kql`](queries/A-28.kql)

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-22 21:59) .. datetime(2026-10-22 22:01)) and Computer == "lk-pg01" and ProcessName =~ "sshd"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Computer, SyslogMessage
```

![A-28: 45.207.216.55 sends HTTP to the SSH port at 22:00:06.](screenshots/A-28.png)

*A-28: 45.207.216.55 sends HTTP to the SSH port at 22:00:06.*

---

<a id="a-29"></a>
### A-29 · Implant launches on lk-pg01

File: [`queries/A-29.kql`](queries/A-29.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-23 01:46) .. datetime(2026-10-23 02:26)) and Computer == "lk-pg01" and EventID == 1
| where Image startswith "/tmp/" or CommandLine startswith "scp -t /tmp/.pg" or CommandLine startswith "chmod +x /tmp/.pg" or CommandLine startswith "nohup /tmp/"
| project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), User, PID = ProcessId, Image, CommandLine
```

![A-29: Which launches produced a running implant.](screenshots/A-29.png)

*A-29: Which launches produced a running implant.*

---

<a id="a-30"></a>
### A-30 · Connections to port 1234 on both hosts

File: [`queries/A-30.kql`](queries/A-30.kql)

```kql
union (LarkfieldSysmonNetwork_CL | where OriginalTime between (datetime(2026-10-23 01:50) .. datetime(2026-10-23 02:30))
        | where Computer == "lk-flow01" and tostring(DestinationPort) == "1234"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Host = Computer, PID = ProcessId, Image, Initiated, SrcPort = SourcePort,
                   Dest = strcat("10.8.0.10:", DestinationPort)),
      (LarkfieldSysmonNetwork_CL | where OriginalTime between (datetime(2026-10-23 01:50) .. datetime(2026-10-23 02:30))
        | where Computer == "lk-pg01" and tostring(DestinationPort) == "1234"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Host = Computer, PID = ProcessId, Image, Initiated, SrcPort = SourcePort,
                   Dest = strcat(DestinationIp, ":", DestinationPort))
| order by UTC asc
```

![A-30: Paired on source port 35434 at 02:25:46.](screenshots/A-30.png)

*A-30: Paired on source port 35434 at 02:25:46.*

---

<a id="a-31"></a>
### A-31 · The CSV file creation

File: [`queries/A-31.kql`](queries/A-31.kql)

```kql
LarkfieldSysmonFile_CL
| where OriginalTime between (datetime(2026-10-23 01:33:20) .. datetime(2026-10-23 01:33:50))
| where Computer == "lk-flow01" and TargetFilename startswith "/tmp/.pg_cache"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Src = strcat("EID", EventID, " lk-flow01"), Detail = strcat(Image, " -> ", TargetFilename)
```

![A-31: psql creates /tmp/.pg_cache.csv at 01:33:46.](screenshots/A-31.png)

*A-31: psql creates /tmp/.pg_cache.csv at 01:33:46.*

---

<a id="a-32"></a>
### A-32 · app_reader authentication by access-rule line

File: [`queries/A-32.kql`](queries/A-32.kql)

```kql
LarkfieldPostgres_CL
| where OriginalTime between (datetime(2026-10-22 22:50) .. datetime(2026-10-23 02:30))
| where RawData has "app_reader" and (RawData has "FATAL" or RawData has "connection authenticated")
| extend UTC = substring(RawData, 0, 23), Result = iff(RawData has "FATAL", "REFUSED", "AUTHENTICATED"),
         HbaLine = extract(@"pg_hba\.conf:(\d+)", 1, RawData)
| project UTC, Pid, Result, HbaLine
```

![A-32: Two refusals, then successes on line 8 (lk-flow01) and line 9 (localhost).](screenshots/A-32.png)

*A-32: Two refusals, then successes on line 8 (lk-flow01) and line 9 (localhost).*

---

<a id="a-33"></a>
### A-33 · Which host each rule line is

File: [`queries/A-33.kql`](queries/A-33.kql)

```kql
LarkfieldPostgres_CL
| where OriginalTime between (datetime(2026-10-22 22:50) .. datetime(2026-10-23 02:30))
| where Pid in ("622824", "625708") and RawData has "connection received"
| project Pid, RawData
```

![A-33: Line 8 is 10.8.0.10; line 9 is the database server itself.](screenshots/A-33.png)

*A-33: Line 8 is 10.8.0.10; line 9 is the database server itself.*

---

<a id="a-34"></a>
### A-34 · Reads of caldermoor.env and the storage requests after them

File: [`queries/A-34.kql`](queries/A-34.kql)

```kql
union (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-22 23:00) .. datetime(2026-10-23 01:58))
        | where Computer == "lk-flow01" and EventID == 1 and CommandLine has "caldermoor.env"
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Src = "EID1 read", User, Detail = CommandLine),
      (LarkfieldStorageBlob_CL | where OriginalTime between (datetime(2026-10-23 01:57) .. datetime(2026-10-23 01:59)) and CallerIpAddress has "45.207.216.55"
        | summarize First = min(OriginalTime), Last = max(OriginalTime), Calls = count() by AuthenticationType
        | project UTC = format_datetime(First, "MM-dd HH:mm:ss.fff"), Src = "Storage", User = "45.207.216.55",
                   Detail = strcat(Calls, " calls, auth=", AuthenticationType, ", until ", format_datetime(Last, "HH:mm:ss")))
| order by UTC asc
```

![A-34: lkadmin's cat at 23:03, the sudo and root rows of the 01:56 read, and the 57 storage requests.](screenshots/A-34.png)

*A-34: lkadmin's cat at 23:03, the sudo and root rows of the 01:56 read, and the 57 storage requests.*

---

<a id="a-35"></a>
### A-35 · The missing parents of the 01:56 read

File: [`queries/A-35.kql`](queries/A-35.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-23 01:56:20) .. datetime(2026-10-23 01:56:21))
| where Computer == "lk-flow01" and EventID == 1 and CommandLine has "caldermoor.env"
| project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), User, ProcessId, ParentProcessId, ParentImage, ParentCommandLine
```

![A-35: The parent processes have no start record.](screenshots/A-35.png)

*A-35: The parent processes have no start record.*

---

<a id="a-36"></a>
### A-36 · Time from the root read to the first external use of the key

File: [`queries/A-36.kql`](queries/A-36.kql)

```kql
let read = toscalar(LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-23 01:50) .. datetime(2026-10-23 02:00))
| where Computer == "lk-flow01" and EventID == 1 and User == "root" and CommandLine has "caldermoor.env" | summarize min(OriginalTime));
let firstUse = toscalar(LarkfieldStorageBlob_CL | where OriginalTime between (datetime(2026-10-23 01:50) .. datetime(2026-10-23 02:00))
| where AuthenticationType == "AccountKey" and CallerIpAddress has "45.207.216.55" | summarize min(OriginalTime));
print RootRead_lkflow01 = format_datetime(read, "HH:mm:ss.fff"), FirstKeyUse_external = format_datetime(firstUse, "HH:mm:ss.fff"),
      GapSeconds = datetime_diff('millisecond', firstUse, read) / 1000.0
```

![A-36: 81.818 seconds.](screenshots/A-36.png)

*A-36: 81.818 seconds.*

---

<a id="a-37"></a>
### A-37 · Every storage caller for the week

File: [`queries/A-37.kql`](queries/A-37.kql)

```kql
LarkfieldStorageBlob_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| extend Caller = tostring(split(CallerIpAddress, ":")[0]), Container = tostring(split(ObjectKey, "/")[2]),
         Blob = strcat_array(array_slice(split(ObjectKey, "/"), 3, 20), "/"),
         Client = case(UserAgentHeader has "logic-apps", "Logic App (reporting)", UserAgentHeader has "curl", "curl (doc fetcher)",
                        UserAgentHeader has "SRP", "Azure platform", UserAgentHeader has "kali", "Python SDK on Kali", UserAgentHeader)
| extend Caller = iff(Caller startswith "192.168.", "192.168.x.x (in-region)", Caller)
| summarize Requests = count(), BlobsDownloaded = dcountif(Blob, OperationName == "GetBlob"), First = min(OriginalTime), Last = max(OriginalTime)
    by Caller, Client, AuthenticationType, Container
```

![A-37: Only the attacker uses the account key; reads and listings only.](screenshots/A-37.png)

*A-37: Only the attacker uses the account key; reads and listings only.*

---

<a id="a-38"></a>
### A-38 · Attacker files against document-checker files

File: [`queries/A-38.kql`](queries/A-38.kql)

```kql
let attacker = LarkfieldStorageBlob_CL | where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where CallerIpAddress has "45.207.216.55" and OperationName == "GetBlob" | distinct ObjectKey;
let fetcher = LarkfieldStorageBlob_CL | where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where CallerIpAddress has "10.8.0.10" and OperationName == "GetBlob" | distinct ObjectKey;
print AttackerBlobs = toscalar(attacker | count), FetcherBlobs = toscalar(fetcher | count),
      InBoth = toscalar(attacker | join kind=inner fetcher on ObjectKey | count),
      AttackerOnly = toscalar(attacker | join kind=leftanti fetcher on ObjectKey | count)
```

![A-38: 55, 55, 55 in both, 0 attacker-only.](screenshots/A-38.png)

*A-38: 55, 55, 55 in both, 0 attacker-only.*

---

<a id="a-39"></a>
### A-39 · Which key signs each client

File: [`queries/A-39.kql`](queries/A-39.kql)

```kql
LarkfieldStorageBlob_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| extend Client = case(UserAgentHeader has "logic-apps", "Logic App (reporting)", UserAgentHeader has "curl", "Doc fetcher (curl)",
                        UserAgentHeader has "kali", "ATTACKER (Kali SDK)", UserAgentHeader has "SRP", "Azure platform", UserAgentHeader)
| extend SigningKey = extract(@"^(\w+-?\d)\(", 1, AuthenticationHash),
         KeyHash = substring(extract(@"^\w+-?\d\(([0-9A-F]+)\)", 1, AuthenticationHash), 0, 12),
         SasSig = substring(extract(@"SasSignature\(([0-9A-F]+)\)", 1, AuthenticationHash), 0, 12)
| summarize Requests = count() by Client, AuthenticationType, SigningKey, KeyHash, SasSig
```

![A-39: Every client traces back to the same key1 hash.](screenshots/A-39.png)

*A-39: Every client traces back to the same key1 hash.*

---

<a id="a-40"></a>
### A-40 · The document checker's own runs: root, curl, output to /dev/null, every day

File: [`queries/A-40.kql`](queries/A-40.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and Computer == "lk-flow01" and EventID == 1
| where Image == "/usr/bin/curl" and CommandLine has "caldermoordocs"
| extend Op = iff(CommandLine has "comp=list", "ListBlobs", "GetBlob"), WritesTo = coalesce(extract(@"-o (\S+)", 1, CommandLine), "no -o (stdout)")
| summarize Runs = count(), Days = dcount(startofday(OriginalTime)), First = format_datetime(min(OriginalTime), "MM-dd HH:mm"), Last = format_datetime(max(OriginalTime), "MM-dd HH:mm"), Users = make_set(User) by Op, WritesTo
```

![A-40: 901 GetBlob runs to /dev/null and 13 listings, all as root, on 8 days (times shown in UTC).](screenshots/A-40.png)

*A-40: 901 GetBlob runs to /dev/null and 13 listings, all as root, on 8 days (times shown in UTC).*

---

<a id="a-41"></a>
### A-41 · The crontab change, relaunch and reboot-time cron run

File: [`queries/A-41.kql`](queries/A-41.kql)

```kql
union (LarkfieldSysmonProcess_CL | where Computer == "lk-flow01" and EventID == 1
        | where (OriginalTime between (datetime(2026-10-23 02:11:50) .. datetime(2026-10-23 02:12:05)) and CommandLine has_any ("crontab", "nohup /tmp/flowise"))
             or (OriginalTime between (datetime(2026-10-25 02:49) .. datetime(2026-10-25 02:50)) and CommandLine has "flowise-healthcheck")
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Src = "EID1", User, PID = ProcessId, Detail = CommandLine),
      (LarkfieldSyslog_CL | where OriginalTime between (datetime(2026-10-25 02:49) .. datetime(2026-10-25 02:50))
        | where Computer == "lk-flow01" and ProcessName =~ "CRON" and SyslogMessage has "opened"
        | project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Src = "syslog CRON", User = "", PID = "", Detail = SyslogMessage)
| order by UTC asc
```

![A-41: 23 Oct change and relaunch; 25 Oct cron session and launch.](screenshots/A-41.png)

*A-41: 23 Oct change and relaunch; 25 Oct cron session and launch.*

---

<a id="a-42"></a>
### A-42 · The lk-pg01 implant's network events after its file was deleted

File: [`queries/A-42.kql`](queries/A-42.kql)

```kql
LarkfieldSysmonNetwork_CL
| where OriginalTime between (datetime(2026-10-25 01:50) .. datetime(2026-10-26)) and Computer == "lk-pg01" and ProcessId == "623888"
| project UTC = format_datetime(OriginalTime, "yyyy-MM-dd HH:mm:ss"), Image, DestinationIp, DestinationPort, SourcePort, Initiated
| order by UTC asc
```

![A-42: /tmp/.pg-maintenance on lk-pg01 on 25 October: two inbound connections from 10.8.0.10 to port 1234 and a metadata call.](screenshots/A-42.png)

*A-42: /tmp/.pg-maintenance on lk-pg01 on 25 October: two inbound connections from 10.8.0.10 to port 1234 and a metadata call.*

---

<a id="a-43"></a>
### A-43 · The history wipe

File: [`queries/A-43.kql`](queries/A-43.kql)

```kql
union (LarkfieldSysmonProcess_CL | where OriginalTime between (datetime(2026-10-23 02:30) .. datetime(2026-10-23 02:31))
        | where EventID == 1 and CommandLine == "cat /dev/null"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Host = Computer, Src = "EID1 process", User, PID = ProcessId, Detail = CommandLine),
      (LarkfieldSysmonFile_CL | where OriginalTime between (datetime(2026-10-23 02:30) .. datetime(2026-10-23 02:31)) and TargetFilename has "history"
        | project UTC = format_datetime(OriginalTime, "HH:mm:ss.fff"), Host = Computer, Src = strcat("EID", EventID, " file"), User, PID = ProcessId,
                   Detail = strcat(Image, " -> ", TargetFilename))
| order by UTC asc
```

![A-43: The same process creates deploy's .bash_history; no file event on lk-flow01.](screenshots/A-43.png)

*A-43: The same process creates deploy's .bash_history; no file event on lk-flow01.*

---

<a id="a-44"></a>
### A-44 · Bracketed-paste artefacts across the week

File: [`queries/A-44.kql`](queries/A-44.kql)

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26)) and EventID == 1 and CommandLine has "&#27"
| project UTC = format_datetime(OriginalTime, "MM-dd HH:mm:ss.fff"), Computer, User, PID = ProcessId, CommandLine
```

![A-44: The only ones, all on lk-pg01 at 02:19:51.](screenshots/A-44.png)

*A-44: The only ones, all on lk-pg01 at 02:19:51.*

---

<a id="a-45"></a>
### A-45 · The real parent of each PW-LARK-0001 alert

File: [`queries/A-45.kql`](queries/A-45.kql)

```kql
let alerted = datatable(UTC:string, ChildPID:string) ["10-22 22:52:39", "513995", "10-23 01:33:27", "521754", "10-23 02:27:55", "524254"];
let procs = LarkfieldSysmonProcess_CL | where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 20:00) .. datetime(2026-10-23 03:00))
| summarize arg_max(OriginalTime, CommandLine, ParentProcessId, ParentImage) by ProcessId;
alerted | join kind=inner (procs | project ChildPID = ProcessId, ParentPID = ParentProcessId, Child = substring(CommandLine, 0, 50)) on ChildPID
| join kind=leftouter (procs | project ParentPID = ProcessId, ParentRealCmd = CommandLine) on ParentPID
| project UTC, ChildPID, Child, ParentPID, ParentRealCmd, IsFlowiseNode = ParentRealCmd == "node /usr/bin/flowise start"
```

![A-45: Only the first alerted process is a child of the Flowise node process.](screenshots/A-45.png)

*A-45: Only the first alerted process is a child of the Flowise node process.*

---

<a id="a-46"></a>
### A-46 · The chat_flow read, the failed chat_message count and the five flowise_admin refusals, 01:59 to 02:35

File: [`queries/A-46.kql`](queries/A-46.kql)

```kql
LarkfieldPostgres_CL
| where OriginalTime between (datetime(2026-10-23 01:59) .. datetime(2026-10-23 02:35))
| where RawData has_any ("chat_flow", "chat_message", "flowise_admin")
| where RawData matches regex "(LOG: +statement:|FATAL:|ERROR:)"
| project UTC = substring(RawData, 11, 12), Pid, Detail = substring(extract(@"\] (.*)$", 1, RawData), 0, 110)
| order by UTC asc
```

![A-46: chat_flow read at 01:59:37, failed chat_message count at 02:25:35, and five flowise_admin refusals by pg_hba.conf.](screenshots/A-46.png)

*A-46: chat_flow read at 01:59:37, failed chat_message count at 02:25:35, and five flowise_admin refusals by pg_hba.conf.*

---

<a id="a-47"></a>
### A-47 · Every database write in the window, by role and verb

File: [`queries/A-47.kql`](queries/A-47.kql)

```kql
LarkfieldPostgres_CL
| where OriginalTime between (datetime(2026-10-22 21:00) .. datetime(2026-10-26))
| where RawData has_any ("statement:", "execute") and RawData matches regex @"(?i)\b(UPDATE|DELETE FROM|INSERT INTO|DROP|ALTER|GRANT|TRUNCATE|CREATE ROLE)\b"
| extend Verb = toupper(extract(@"(?i)\b(UPDATE|DELETE FROM|INSERT INTO|DROP|ALTER|GRANT|TRUNCATE|CREATE ROLE)\b", 1, RawData)),
         Who = extract(@"\] (\w+)@(\w+)", 1, RawData), Db = extract(@"\] \w+@(\w+)", 1, RawData)
| summarize Writes = count(), FirstUTC = format_datetime(min(OriginalTime), "yyyy-MM-dd HH:mm:ss"), LastUTC = format_datetime(max(OriginalTime), "yyyy-MM-dd HH:mm:ss") by Who, Db, Verb
```

![A-47: every write in the window is flowise_app on the flowise database: 572 inserts, 76 updates, 20 deletes.](screenshots/A-47.png)

*A-47: every write in the window is flowise_app on the flowise database: 572 inserts, 76 updates, 20 deletes.*
