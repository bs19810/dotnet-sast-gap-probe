# Gap-probe scorecard

Cases: 154  |  TP 92  FN 0  FP 0  TN 62  |  unlabeled findings 0

## Per rule

| rule | TP | FN | FP | TN | recall | FP-rate |
|---|---|---|---|---|---|---|
| cs/command-line-injection | 9 | 0 | 0 | 6 | 100% | 0% |
| cs/information-exposure-through-exception | 8 | 0 | 0 | 3 | 100% | 0% |
| cs/log-forging | 11 | 0 | 0 | 6 | 100% | 0% |
| cs/path-injection | 9 | 0 | 0 | 6 | 100% | 0% |
| cs/sql-injection | 38 | 0 | 0 | 22 | 100% | 0% |
| cs/web/unvalidated-url-redirection | 11 | 0 | 0 | 9 | 100% | 0% |
| cs/web/xss | 6 | 0 | 0 | 10 | 100% | 0% |

## Per layer (engine = data-flow, rule = sinks/sources/barriers)

| layer | TP | FN | FP | TN |
|---|---|---|---|---|
| engine | 36 | 0 | 0 | 18 |
| rule | 56 | 0 | 0 | 44 |

## Gaps (0)

| status | case | rule | layer:topic | location |
|---|---|---|---|---|

## Findings of other (unprobed) rules (1)

- cs/web/cookie-secure-not-set @ Controllers/InfoRulesController.cs:85

## All cases

| status | case | rule | expect | layer:topic | location |
|---|---|---|---|---|---|
| TP | R-CMD-01 | cs/command-line-injection | TP | rule:process-start-arguments | Controllers/CmdRulesController.cs:15 |
| TP | R-CMD-02 | cs/command-line-injection | TP | rule:psi-ctor | Controllers/CmdRulesController.cs:22 |
| TP | R-CMD-03 | cs/command-line-injection | TP | rule:psi-filename-setter | Controllers/CmdRulesController.cs:30 |
| TP | R-CMD-04 | cs/command-line-injection | TP | rule:psi-workingdirectory-setter | Controllers/CmdRulesController.cs:38 |
| TP | R-CMD-05 | cs/command-line-injection | TP | rule:psi-argumentlist-into-shell | Controllers/CmdRulesController.cs:47 |
| TN | R-CMD-06 | cs/command-line-injection | SAFE | rule:allowlist-ternary | Controllers/CmdRulesController.cs:56 |
| TN | R-CMD-07 | cs/command-line-injection | SAFE | rule:int-parameter | Controllers/CmdRulesController.cs:63 |
| TN | R-CMD-08 | cs/command-line-injection | SAFE | rule:regex-allowlist-guard | Controllers/CmdRulesController.cs:71 |
| TN | R-CMD-09 | cs/command-line-injection | SAFE | rule:argumentlist-non-shell | Controllers/CmdRulesController.cs:81 |
| TN | R-CMD-10 | cs/command-line-injection | SAFE | rule:argumentlist-shell-script-no-command-flag | Controllers/CmdRulesController.cs:91 |
| TP | R-CMD-11 | cs/command-line-injection | TP | rule:argumentlist-shell-initializer | Controllers/CmdRulesController.cs:101 |
| TP | R-CMD-12 | cs/command-line-injection | TP | rule:regex-unanchored | Controllers/CmdRulesController.cs:110 |
| TP | R-CMD-13 | cs/command-line-injection | TP | rule:regex-class-admits-metachars | Controllers/CmdRulesController.cs:118 |
| TP | R-CMD-14 | cs/command-line-injection | TP | rule:regex-result-not-enforced | Controllers/CmdRulesController.cs:126 |
| TN | R-CMD-15 | cs/command-line-injection | SAFE | rule:regex-word-class-positive-branch | Controllers/CmdRulesController.cs:133 |
| TP | R-INF-01 | cs/information-exposure-through-exception | TP | rule:htmlstring-exception-tostring | Controllers/InfoRulesController.cs:23 |
| TP | R-INF-02 | cs/information-exposure-through-exception | TP | rule:htmlstring-stacktrace | Controllers/InfoRulesController.cs:34 |
| TP | R-INF-03 | cs/information-exposure-through-exception | TP | rule:statuscode-body | Controllers/InfoRulesController.cs:45 |
| TP | R-INF-04 | cs/information-exposure-through-exception | TP | rule:contentresult | Controllers/InfoRulesController.cs:55 |
| TP | R-INF-05 | cs/information-exposure-through-exception | TP | rule:serialized-exception-object | Controllers/InfoRulesController.cs:65 |
| TP | R-INF-06 | cs/information-exposure-through-exception | TP | rule:problem-details | Controllers/InfoRulesController.cs:75 |
| TP | R-INF-07 | cs/information-exposure-through-exception | TP | rule:aspnetcore-cookie | Controllers/InfoRulesController.cs:85 |
| TN | R-INF-08 | cs/information-exposure-through-exception | SAFE | rule:exception-message-only | Controllers/InfoRulesController.cs:96 |
| TN | R-INF-09 | cs/information-exposure-through-exception | SAFE | rule:server-side-logging | Controllers/InfoRulesController.cs:107 |
| TP | R-INF-10 | cs/information-exposure-through-exception | TP | engine:anonymous-object-member | Controllers/InfoRulesController.cs:118 |
| TN | R-INF-11 | cs/information-exposure-through-exception | SAFE | engine:anonymous-object-message-only | Controllers/InfoRulesController.cs:128 |
| TP | R-LOG-01 | cs/log-forging | TP | rule:structured-params-array | Controllers/LogRulesController.cs:19 |
| TP | R-LOG-02 | cs/log-forging | TP | rule:message-concat | Controllers/LogRulesController.cs:26 |
| TP | R-LOG-03 | cs/log-forging | TP | rule:message-interpolation | Controllers/LogRulesController.cs:33 |
| TP | R-LOG-04 | cs/log-forging | TP | rule:log-with-level | Controllers/LogRulesController.cs:40 |
| TP | R-LOG-05 | cs/log-forging | TP | rule:trace-writeline | Controllers/LogRulesController.cs:47 |
| TN | R-LOG-06 | cs/log-forging | SAFE | rule:crlf-strip-both | Controllers/LogRulesController.cs:55 |
| TP | R-LOG-07 | cs/log-forging | TP | rule:crlf-strip-partial | Controllers/LogRulesController.cs:63 |
| TN | R-LOG-08 | cs/log-forging | SAFE | rule:int-parameter | Controllers/LogRulesController.cs:70 |
| TP | R-LOG-09 | cs/log-forging | TP | rule:beginscope | Controllers/LogRulesController.cs:77 |
| TN | R-LOG-10 | cs/log-forging | SAFE | rule:guid-parameter | Controllers/LogRulesController.cs:84 |
| TP | R-LOG-11 | cs/log-forging | TP | engine:logger-passed-cross-file | Engine/AuditService.cs:12 |
| TN | R-LOG-12 | cs/log-forging | SAFE | rule:replacelineendings | Controllers/LogRulesController.cs:99 |
| TN | R-LOG-13 | cs/log-forging | SAFE | rule:uri-escapedatastring | Controllers/LogRulesController.cs:107 |
| TP | R-LOG-14 | cs/log-forging | TP | rule:source-useragent-header | Controllers/LogRulesController.cs:114 |
| TN | R-LOG-15 | cs/log-forging | SAFE | rule:webutility-urlencode | Controllers/LogRulesController.cs:123 |
| TP | R-LOG-16 | cs/log-forging | TP | rule:htmlencode-keeps-newlines | Controllers/LogRulesController.cs:130 |
| TP | R-LOG-17 | cs/log-forging | TP | rule:escapeuristring-not-a-barrier | Controllers/LogRulesController.cs:137 |
| TP | R-PATH-01 | cs/path-injection | TP | rule:file-read-path-combine | Controllers/PathRulesController.cs:15 |
| TP | R-PATH-02 | cs/path-injection | TP | rule:directory-getfiles | Controllers/PathRulesController.cs:22 |
| TP | R-PATH-03 | cs/path-injection | TP | rule:file-delete | Controllers/PathRulesController.cs:29 |
| TP | R-PATH-04 | cs/path-injection | TP | rule:streamwriter-ctor | Controllers/PathRulesController.cs:36 |
| TP | R-PATH-05 | cs/path-injection | TP | rule:weak-endswith-guard | Controllers/PathRulesController.cs:44 |
| TN | R-PATH-06 | cs/path-injection | SAFE | rule:getfilename-sanitizer | Controllers/PathRulesController.cs:52 |
| TN | R-PATH-07 | cs/path-injection | SAFE | rule:containment-guard-enforced | Controllers/PathRulesController.cs:61 |
| TP | R-PATH-08 | cs/path-injection | TP | rule:containment-guard-not-enforced | Controllers/PathRulesController.cs:70 |
| TP | R-PATH-09 | cs/path-injection | TP | rule:controller-physicalfile | Controllers/PathRulesController.cs:77 |
| TP | R-PATH-10 | cs/path-injection | TP | rule:file-openread | Controllers/PathRulesController.cs:83 |
| TN | R-PATH-11 | cs/path-injection | SAFE | rule:int-parameter | Controllers/PathRulesController.cs:90 |
| TN | R-PATH-12 | cs/path-injection | SAFE | rule:separator-reject-guard | Controllers/PathRulesController.cs:98 |
| TP | R-PATH-13 | cs/path-injection | TP | rule:physicalfileresult-ctor | Controllers/PathRulesController.cs:107 |
| TN | R-PATH-14 | cs/path-injection | SAFE | rule:physicalfile-getfilename | Controllers/PathRulesController.cs:113 |
| TN | R-PATH-15 | cs/path-injection | SAFE | rule:controller-file-virtual-path | Controllers/PathRulesController.cs:119 |
| TP | E01 | cs/sql-injection | TP | engine:di-interface-dispatch | Engine/SqlUserStore.cs:10 |
| TP | E02 | cs/sql-injection | TP | engine:virtual-override-dispatch | Engine/Finders.cs:12 |
| TP | E03 | cs/sql-injection | TP | engine:lambda-parameter | Controllers/EngineGapsController.cs:37 |
| TP | E03b | cs/sql-injection | TP | engine:lambda-captured-variable | Controllers/EngineGapsController.cs:48 |
| TP | E04 | cs/sql-injection | TP | engine:async-await-callee | Engine/AsyncRepo.cs:10 |
| TP | E05 | cs/sql-injection | TP | engine:field-across-methods | Engine/Holders.cs:12 |
| TP | E06 | cs/sql-injection | TP | engine:static-field | Controllers/EngineGapsController.cs:76 |
| TP | E07 | cs/sql-injection | TP | engine:list-element | Controllers/EngineGapsController.cs:84 |
| TP | E08 | cs/sql-injection | TP | engine:dictionary-value | Controllers/EngineGapsController.cs:93 |
| TP | E09 | cs/sql-injection | TP | engine:out-parameter | Controllers/EngineGapsController.cs:101 |
| TP | E10 | cs/sql-injection | TP | engine:stringbuilder | Controllers/EngineGapsController.cs:110 |
| TP | E11 | cs/sql-injection | TP | engine:string-format | Controllers/EngineGapsController.cs:118 |
| TP | E12 | cs/sql-injection | TP | engine:string-interpolation | Controllers/EngineGapsController.cs:126 |
| TP | E13 | cs/sql-injection | TP | engine:ternary-branch | Controllers/EngineGapsController.cs:134 |
| TP | E14 | cs/sql-injection | TP | engine:null-coalesce | Controllers/EngineGapsController.cs:142 |
| TP | E15 | cs/sql-injection | TP | engine:three-hop-cross-file | Engine/OrderRepo.cs:10 |
| TP | E16 | cs/sql-injection | TP | engine:generic-method-return | Controllers/EngineGapsController.cs:153 |
| TP | E17 | cs/sql-injection | TP | engine:extension-method-return | Controllers/EngineGapsController.cs:161 |
| TP | E18 | cs/sql-injection | TP | engine:linq-pipeline | Controllers/EngineGapsController.cs:169 |
| TP | E19 | cs/sql-injection | TP | engine:body-model-depth1 | Controllers/EngineGapsController.cs:176 |
| TP | E20 | cs/sql-injection | TP | engine:body-model-depth2 | Controllers/EngineGapsController.cs:183 |
| TP | E21 | cs/sql-injection | TP | engine:source-request-header | Controllers/EngineGapsController.cs:191 |
| TP | E22 | cs/sql-injection | TP | engine:source-request-cookie | Controllers/EngineGapsController.cs:199 |
| TP | E23 | cs/sql-injection | TP | engine:source-request-form | Controllers/EngineGapsController.cs:207 |
| TP | E24 | cs/sql-injection | TP | engine:source-request-query | Controllers/EngineGapsController.cs:215 |
| TP | E25 | cs/sql-injection | TP | engine:source-route-param | Controllers/EngineGapsController.cs:222 |
| TP | E26 | cs/sql-injection | TP | engine:local-function | Controllers/EngineGapsController.cs:230 |
| TP | E27 | cs/sql-injection | TP | engine:string-concat-call | Controllers/EngineGapsController.cs:238 |
| TP | E28 | cs/sql-injection | TP | engine:string-method-chain | Controllers/EngineGapsController.cs:246 |
| TP | E29 | cs/sql-injection | TP | engine:array-param-join | Controllers/EngineGapsController.cs:254 |
| TP | E30 | cs/sql-injection | TP | engine:overwrite-only-on-one-branch | Controllers/EngineGapsController.cs:356 |
| TP | E31 | cs/sql-injection | TP | engine:constant-then-out-argument | Controllers/EngineGapsController.cs:365 |
| TP | E32 | cs/sql-injection | TP | engine:array-element-store | Controllers/EngineGapsController.cs:374 |
| TP | E33 | cs/sql-injection | TP | engine:list-foreach-lambda | Controllers/EngineGapsController.cs:382 |
| TP | R-SQL-01 | cs/sql-injection | TP | rule:sqlcommand-ctor | Controllers/SqlRulesController.cs:18 |
| TP | R-SQL-02 | cs/sql-injection | TP | rule:commandtext-setter | Controllers/SqlRulesController.cs:26 |
| TP | R-SQL-03 | cs/sql-injection | TP | rule:ef-fromsqlraw | Controllers/SqlRulesController.cs:34 |
| TP | R-SQL-04 | cs/sql-injection | TP | rule:ef-executesqlraw | Controllers/SqlRulesController.cs:42 |
| TN | R-SQL-05 | cs/sql-injection | SAFE | rule:parameterized-addwithvalue | Controllers/SqlRulesController.cs:50 |
| TN | R-SQL-06 | cs/sql-injection | SAFE | rule:ef-fromsqlinterpolated | Controllers/SqlRulesController.cs:58 |
| TN | R-SQL-07 | cs/sql-injection | SAFE | rule:ef-executesqlraw-with-params | Controllers/SqlRulesController.cs:66 |
| TN | R-SQL-08 | cs/sql-injection | SAFE | rule:linq-to-entities | Controllers/SqlRulesController.cs:74 |
| TN | R-SQL-09 | cs/sql-injection | SAFE | rule:ef-executesqlinterpolated | Controllers/SqlRulesController.cs:82 |
| TN | S01 | cs/sql-injection | SAFE | engine:overwritten-before-sink | Controllers/EngineGapsController.cs:265 |
| TN | S02 | cs/sql-injection | SAFE | engine:int-parse | Controllers/EngineGapsController.cs:273 |
| TN | S03 | cs/sql-injection | SAFE | engine:int-parameter | Controllers/EngineGapsController.cs:280 |
| TN | S04 | cs/sql-injection | SAFE | engine:guid-parse | Controllers/EngineGapsController.cs:288 |
| TN | S05 | cs/sql-injection | SAFE | engine:constant-only | Controllers/EngineGapsController.cs:295 |
| TN | S06 | cs/sql-injection | SAFE | engine:enum-parse | Controllers/EngineGapsController.cs:303 |
| TN | S07 | cs/sql-injection | SAFE | engine:context-sensitive-return | Controllers/EngineGapsController.cs:312 |
| TN | S08 | cs/sql-injection | SAFE | engine:object-insensitive-field | Engine/Holders.cs:23 |
| TN | S09 | cs/sql-injection | SAFE | engine:allowlist-ternary | Controllers/EngineGapsController.cs:329 |
| TN | S10 | cs/sql-injection | SAFE | engine:length-int | Controllers/EngineGapsController.cs:337 |
| TN | S11 | cs/sql-injection | SAFE | engine:bool-derived | Controllers/EngineGapsController.cs:345 |
| TN | S12 | cs/sql-injection | SAFE | engine:static-field-constant-only | Controllers/EngineGapsController.cs:389 |
| TN | S13 | cs/sql-injection | SAFE | engine:other-dictionary-instance | Controllers/EngineGapsController.cs:400 |
| TN | S14 | cs/sql-injection | SAFE | engine:lambda-called-with-constant | Controllers/EngineGapsController.cs:409 |
| TN | S15 | cs/sql-injection | SAFE | engine:linq-filter-predicate-only | Controllers/EngineGapsController.cs:417 |
| TN | S16 | cs/sql-injection | SAFE | engine:out-parameter-constant | Controllers/EngineGapsController.cs:425 |
| TN | S17 | cs/sql-injection | SAFE | engine:local-function-ignores-arg | Controllers/EngineGapsController.cs:433 |
| TP | R-RED-01 | cs/web/unvalidated-url-redirection | TP | rule:redirect-permanent | Controllers/RedirectRulesController.cs:14 |
| TP | R-RED-02 | cs/web/unvalidated-url-redirection | TP | rule:redirectresult-ctor | Controllers/RedirectRulesController.cs:20 |
| TP | R-RED-03 | cs/web/unvalidated-url-redirection | TP | rule:response-redirect | Controllers/RedirectRulesController.cs:26 |
| TP | R-RED-04 | cs/web/unvalidated-url-redirection | TP | rule:headers-location-property | Controllers/RedirectRulesController.cs:33 |
| TP | R-RED-05 | cs/web/unvalidated-url-redirection | TP | rule:headers-location-indexer | Controllers/RedirectRulesController.cs:40 |
| TN | R-RED-06 | cs/web/unvalidated-url-redirection | SAFE | rule:islocalurl-guard | Controllers/RedirectRulesController.cs:49 |
| TN | R-RED-07 | cs/web/unvalidated-url-redirection | SAFE | rule:localredirect | Controllers/RedirectRulesController.cs:57 |
| TN | R-RED-08 | cs/web/unvalidated-url-redirection | SAFE | rule:fixed-path-query-prefix | Controllers/RedirectRulesController.cs:63 |
| TP | R-RED-09 | cs/web/unvalidated-url-redirection | TP | rule:guard-computed-not-enforced | Controllers/RedirectRulesController.cs:71 |
| TN | R-RED-10 | cs/web/unvalidated-url-redirection | SAFE | rule:urlencode | Controllers/RedirectRulesController.cs:77 |
| TP | R-RED-11 | cs/web/unvalidated-url-redirection | TP | rule:request-query-source | Controllers/RedirectRulesController.cs:84 |
| TN | R-RED-12 | cs/web/unvalidated-url-redirection | SAFE | rule:exact-match-allowlist | Controllers/RedirectRulesController.cs:91 |
| TN | R-RED-13 | cs/web/unvalidated-url-redirection | SAFE | rule:uri-host-check | Controllers/RedirectRulesController.cs:98 |
| TP | R-RED-14 | cs/web/unvalidated-url-redirection | TP | rule:equality-rejects-only-one-value | Controllers/RedirectRulesController.cs:105 |
| TN | R-RED-15 | cs/web/unvalidated-url-redirection | SAFE | rule:new-uri-host-check | Controllers/RedirectRulesController.cs:113 |
| TP | R-RED-16 | cs/web/unvalidated-url-redirection | TP | rule:host-check-on-unrelated-uri | Controllers/RedirectRulesController.cs:121 |
| TN | R-RED-17 | cs/web/unvalidated-url-redirection | SAFE | rule:string-equals-allowlist | Controllers/RedirectRulesController.cs:128 |
| TP | R-RED-18 | cs/web/unvalidated-url-redirection | TP | rule:redirectresult-url-setter | Controllers/RedirectRulesController.cs:135 |
| TP | R-RED-19 | cs/web/unvalidated-url-redirection | TP | rule:createdresult-location | Controllers/RedirectRulesController.cs:142 |
| TN | R-RED-20 | cs/web/unvalidated-url-redirection | SAFE | rule:request-headers-not-sink | Controllers/RedirectRulesController.cs:148 |
| TP | R-XSS-01 | cs/web/xss | TP | rule:htmlstring-ctor | Controllers/XssRulesController.cs:17 |
| TP | R-XSS-02 | cs/web/xss | TP | rule:markupstring-ctor | Controllers/XssRulesController.cs:24 |
| TP | R-XSS-03 | cs/web/xss | TP | rule:markupstring-explicit-cast | Controllers/XssRulesController.cs:31 |
| TP | R-XSS-04 | cs/web/xss | TP | rule:contentresult-text-html | Controllers/XssRulesController.cs:38 |
| TP | R-XSS-05 | cs/web/xss | TP | rule:response-writeasync-html | Controllers/XssRulesController.cs:45 |
| TN | R-XSS-06 | cs/web/xss | SAFE | rule:htmlencoder-encode | Controllers/XssRulesController.cs:51 |
| TN | R-XSS-07 | cs/web/xss | SAFE | rule:webutility-htmlencode | Controllers/XssRulesController.cs:58 |
| TN | R-XSS-08 | cs/web/xss | SAFE | rule:contentresult-text-plain | Controllers/XssRulesController.cs:65 |
| TN | R-XSS-09 | cs/web/xss | SAFE | rule:uri-escapedatastring | Controllers/XssRulesController.cs:71 |
| TN | R-XSS-10 | cs/web/xss | SAFE | rule:json-response | Controllers/XssRulesController.cs:78 |
| TN | R-XSS-11 | cs/web/xss | SAFE | rule:int-parameter | Controllers/XssRulesController.cs:84 |
| TP | R-XSS-12 | cs/web/xss | TP | rule:contentresult-init-text-html | Controllers/XssRulesController.cs:91 |
| TN | R-XSS-13 | cs/web/xss | SAFE | rule:contentresult-init-text-plain | Controllers/XssRulesController.cs:97 |
| TN | R-XSS-14 | cs/web/xss | SAFE | rule:response-writeasync-text-plain | Controllers/XssRulesController.cs:104 |
| TN | R-XSS-15 | cs/web/xss | SAFE | rule:contentresult-default-text-plain | Controllers/XssRulesController.cs:110 |
| TN | R-XSS-16 | cs/web/xss | SAFE | rule:contentresult-json | Controllers/XssRulesController.cs:116 |
