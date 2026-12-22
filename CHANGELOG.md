**繁體中文** | [English](CHANGELOG.en.md)

# 版本紀錄

與 gopcua 基準的逐項差異見 [docs/CHANGES.md](docs/CHANGES.md)。

## 未發布

- 伺服器：`Close()` 之後舊伺服器（含整個位址空間）最長要 75 分鐘才會被回收——只要曾有任何用戶端連線（連只呼叫 GetEndpoints 也算）。原因是安全通道的 token 到期計時器在通道結束時沒有停止，回呼經通道設定一路抓住整個 `Server`；應用程式關閉後重建伺服器（例如套用新設定）時，每重建一次就多佔一份位址空間。通道結束時現在會停止計時器，並切斷計時器對通道的參照（新增 `uasc.SecureChannel.StopTimers`）；只停止計時器不夠，Go 執行期可能把已停止的計時器連同回呼留到原定的到期時間。
- 伺服器：訂閱編號改從隨機值起算。之前每個伺服器都從 1 起算，伺服器重新啟動或重建後，有多個訂閱的用戶端（gopcua 與本套件）重連時逐一刪除舊編號再重建，會刪到自己剛重建好、編號相同的訂閱，8 個可能只剩 1 個，兩邊都沒有錯誤訊息。
- `certs.Store`：以相同檔名覆寫信任憑證、簽發者憑證或 CRL 也會自動重新載入。之前只看資料夾的修改時間，覆寫檔案不會改變它，更新 CRL 後被撤銷的憑證仍被接受，直到重新啟動或資料夾有檔案增減。
- 伺服器：`server.MaxMessageSize(bytes)` 設定接受的最大訊息（預設 2 MiB 不變）。gopcua 等用戶端重連後會用一個請求重建整個訂閱，項目多時超過 2 MiB 就一直失敗。
- 伺服器：`Server.RecheckAccess()`——改了 `CanRead` 允許的範圍後呼叫，值不再變動的變數的監控項目也會收到 `BadUserAccessDenied`（之前只有下一個新值才會檢查，靜態值一直不會）；權限恢復後重新送出目前的值。README 原本寫「立刻停止送值」，已更正。
- 伺服器：`Server.SetDisplayName`、`Server.SetDescription` 修改既有節點的顯示名稱與說明，NodeId 不變，用戶端的監控項目不受影響。之前只能 `RemoveNode` 再重建，整個子樹的監控項目都會收到 `Bad_NodeIdUnknown`。
- 伺服器：`Server.CloseSessionsWithCertificate(thumbprint)` 關掉使用某張用戶端憑證的所有工作階段（`certs.Store.Untrust` 之後用）；`SessionInfo` 增加 `ClientCertThumbprint`（與 `certs.Thumbprint` 同格式）。之前只能用 ApplicationUri 比對 `ClientURI`，不同憑證可能同一個 URI。
- 伺服器：`Stats.MonitoredItems` 回報整台伺服器目前的監控項目數；ServerCapabilities 的 MaxMonitoredItems、MaxMonitoredItemsPerSubscription 回報設定的上限（之前沒有值）。
- 伺服器：`Server.Reconfigure(opts...)` 不重建伺服器就換掉加密原則、登入方式、驗證函式、信任清單、上限等選項；用到已關閉的加密原則或登入方式的工作階段會被關掉，其他連線不受影響。憑證、端點等需要重建的選項回 `ErrRestartRequired`。ServerCapabilities 的上限值改為讀取時取目前設定。
- 伺服器：`server.RequireTrustStore(true)`——開了 None 以外的加密原則卻沒設 `TrustStore`（或開了憑證登入卻沒有可驗證使用者憑證的信任清單）時，`Start` 直接失敗，而不是只記一行警告、接受所有用戶端憑證。預設不變（false）。
- 伺服器：大型位址空間省記憶體。節點結構縮小（少用的屬性移到另外的結構，264 → 176 位元組）、型別節點的大量反向參照索引改存雜湊與計數（不再為每個參照存兩個鍵字串）、空的說明不配置物件、內建資料型別的 NodeId 共用。24 萬個變數建完後的 Go 堆積從約 268 MB 降到約 185 MB（−31%），每個變數設 `Unit` 時從約 574 MB 降到約 436 MB（−24%）；建樹時間也少約 15%。
- 伺服器：`server.AuditHook` 稽核事件——安全通道被拒（憑證不受信任、金鑰太短、加密原則沒開）、工作階段建立／被拒／啟用／登入被拒／結束（附結束原因），每個事件附來源位址、用戶端憑證、使用者與原因。之前只有記錄檔文字，金鑰太短被拒更只有 DEBUG 訊息。

## v0.2.5（2026-12-22）

- 伺服器：`Limits` 增加 `MaxMonitoredItemsPerSession` 與 `MaxMonitoredItems`（整台伺服器）監控項目上限，超過的項目回 `BadTooManyMonitoredItems`。預設 0，不限制。
- 伺服器：沒有在時限內登入成功的工作階段（例如密碼錯誤）會關閉，不再佔用 `MaxSessions` 名額到逾時（最長 1 小時）。時限是 `Limits.ActivationTimeout`，預設 30 秒。
- 伺服器：`SessionInfo` 增加 `SecurityPolicyURI` 與 `SecurityMode`。
- 伺服器：由伺服器自己計算的標準變數（例如 `ServerDiagnostics.EnabledFlag`，i=2294）改為不可寫，寫入回 `BadNotWritable`。之前回 `Good` 但值沒有改變。

## v0.2.4（2026-12-21）

- 伺服器：`AddVariable` 加上大量點位時不再變慢。之前每加一個點都會掃過型別節點與父資料夾的所有參照，4 萬點要 1 分鐘、24 萬點超過半小時；現在參照多的節點會建索引，24 萬點幾秒內建完，記憶體也少了約 180 MB。
- README：加密原則（Aes128、Aes256）、大量點位的上限設定與記憶體參考數據、中斷用戶端連線、uatester 說明。

## v0.2.3（2026-11-25）

- 用戶端 `Subscribe` 不限點數：依伺服器的 MaxMonitoredItemsPerCall 分批建立監控項目；訂閱滿了（Bad_TooManyMonitoredItems）自動再開一個訂閱。之前一次全部送出，超過伺服器上限（本套件伺服器預設單一請求 5,000 個）就整個失敗。`Subscription.Count()` 回報用了幾個訂閱。
- 用戶端支援 `nsu=<命名空間 URI>;<id>` 形式的 NodeID（讀、寫、訂閱、瀏覽、方法、歷史全部適用），伺服器重新啟動後命名空間順序改變也不受影響；`Client.NSU` 把 `ns=` 轉成 `nsu=`。
- 用戶端 `Options.VerifyServer`：連線前檢查伺服器憑證，可用來記住第一次看到的憑證（TOFU）；`Options.ApplicationName` 設定伺服器看到的應用程式名稱；`EndpointInfo.Thumbprint` 與 `CertThumbprint`。
- 伺服器：`Server.SessionOf(ctx)` 在寫入、方法、確認警報的回呼裡取得是哪個用戶端；`SessionInfo` 增加 ClientName、ClientAddr、Created、MonitoredItems；`Server.CloseSession` 中斷連線。
- 信任清單：`certs.Store` 增加 `Trusted`、`Untrust`、`DeleteRejected`。

## v0.2.2（2026-11-25）

安全性修正（感謝私下通報）：

- **解碼器遞迴深度**（未驗證即可觸發的 DoS）：Variant、DataValue、DiagnosticInfo、ExtensionObject 可以無限巢狀，一個不到 2 MiB 的訊息就能讓伺服器 stack overflow 直接結束程序（recover 攔不住）。巢狀深度上限改為 100，超過回 `BadEncodingLimitsExceeded`。
- **IndexRange 溢位**：IndexRange 上界設成 int 最大值時，下次值變動會在沒有 recover 的 goroutine panic，整個伺服器結束；32 位元（armv7）上觸發值只是 `2147483647`。
- **用戶端憑證綁定**：用戶端原本接受 OpenSecureChannel 回應裡換掉的伺服器憑證，TrustStore 只保護第一次連線，自動重連時中間人可以冒充伺服器並取得使用者密碼。現在回應的憑證與安全原則必須和開通道時相同；CreateSession 的伺服器憑證也必須是通道的憑證，簽章驗證失敗改回傳錯誤（之前只寫 log）。
- **訂閱的讀取權限**：推送型（`AddVariable` 加的變數）監控項目只在建立時檢查 `CanRead`，之後取消權限，訂閱仍持續收到新值。現在每個值都會檢查，被拒時送 `BadUserAccessDenied`，恢復權限後繼續送值。
- **憑證撤銷**：個別信任（放在 `trusted/certs`）的 CA 簽發憑證不會檢查 CRL，`RequireCRL` 也沒作用，被 CA 撤銷後仍可連線。現在會到簽發者的 CRL 檢查撤銷；找不到簽發者時，`RequireCRL` 會拒絕。

## v0.2.1（2026-11-24）

- **32 位元（armv7）修正**：安全通道與 monitor 的 64 位元計數器在 32 位元平台沒有對齊，收到第一個服務請求就 panic、連線被關閉（用戶端看到 BadTCPInternalError）。CI 加上 32 位元測試。
- 伺服器：用戶端用不在設定清單裡的位址連線時（例如用 IP 連、伺服器設定的是主機名稱），回報的端點網址改用用戶端所用的位址，沒有 DNS 的內網也連得上。
- 用戶端修正：伺服器回報的端點網址若用用戶端查不到的主機名稱（現場很常見），改連使用者指定的主機（保留回報的埠與路徑）；之前會卡在 DNS 查詢而連不上。

## v0.2.0（2026-11-24）

- 伺服器：`Server.AddReference`，在兩個已存在的節點之間加參照（例如讓舊資料夾也列出同一個點位，不必複製節點）。

## v0.1.0（2026-11-24）

第一個公開版本，以 gopcua v0.9.2 為基礎。

- 安全通道加固：加密原則不可降級、用戶端憑證驗證與 PKI 目錄、chunk 上限、遠端 panic 防護。
- 伺服器重寫：位址空間、讀寫、瀏覽、訂閱、身分驗證與權限、方法、事件、警報（A&C）、歷史（Raw、AtTime、Processed、Events）。區域物件會收到底下點位的事件與警報；ConditionRefresh 不會改變警報的 EventId，多個用戶端可以同時確認警報。
- 新的高階用戶端套件 `client`，功能與伺服器對應：讀寫、瀏覽、節點屬性、訂閱（deadband、佇列、觸發條件）、方法呼叫、事件與警報（訂閱、Refresh、確認）、歷史、伺服器狀態、端點列表。
- 測試工具在獨立專案 [uatester](https://github.com/ka1hung/uatester)。
