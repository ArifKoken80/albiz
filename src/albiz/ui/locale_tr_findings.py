"""Turkish display text for module findings, keyed by the English template.

``{0}``, ``{1}``... stand for the values a module inserts (paths, names,
counts); they are matched in the English text and kept as they are. Reports
are not translated: they stay the English evidence record.
"""

from __future__ import annotations

TR_FINDINGS: dict[str, str] = {
    "{0} finding(s); strongest: {1} ({2}, {3} confidence).": (
        "{0} bulgu; en güçlüsü: {1} ({2}, {3} güven)."
    ),
    # accounts
    "{0} accounts have administrator rights": "{0} hesabın yönetici hakları var",
    "Every administrator account is a path to full control. Daily work should use a standard "
    "account.": "Her yönetici hesabı tam denetime giden bir yoldur. Günlük işler standart bir "
    "hesapla yapılmalı.",
    "Remove administrator rights from accounts that do not need them.": (
        "İhtiyacı olmayan hesapların yönetici haklarını kaldırın."
    ),
    "Guest account is enabled": "Konuk hesabı etkin",
    "The built-in Guest account ({0}) is enabled.": "Yerleşik Konuk hesabı ({0}) etkin.",
    "Expected: disabled. Guest allows anonymous-style local and network access.": (
        "Beklenen: devre dışı. Konuk hesabı anonim benzeri yerel ve ağ erişimine izin verir."
    ),
    "Disable the Guest account.": "Konuk hesabını devre dışı bırakın.",
    "Enabled account may have no password: {0}": "Etkin hesabın parolası olmayabilir: {0}",
    "Account {0} has the 'password not required' flag.": (
        "{0} hesabında 'parola gerekmez' bayrağı var."
    ),
    "The flag allows an empty password. It does not prove the password is empty, hence medium "
    "confidence.": "Bu bayrak boş parolaya izin verir. Parolanın boş olduğunu kanıtlamaz; bu "
    "yüzden güven orta.",
    "Set a strong password and clear the flag (net user NAME /passwordreq:yes).": (
        "Güçlü bir parola belirleyin ve bayrağı kaldırın (net user AD /passwordreq:yes)."
    ),
    "Built-in Administrator account is enabled": "Yerleşik Administrator hesabı etkin",
    "The built-in Administrator account ({0}) is enabled.": (
        "Yerleşik Administrator hesabı ({0}) etkin."
    ),
    "Its name and SID are well known, it is a common brute-force target, and by default it is "
    "not subject to UAC.": "Adı ve SID'i herkesçe bilinir, sık kaba kuvvet hedefidir ve "
    "varsayılan olarak UAC'ye tabi değildir.",
    "Disable it and use named administrator accounts (or manage it with Windows LAPS).": (
        "Devre dışı bırakıp kişiye özel yönetici hesapları kullanın (veya Windows LAPS ile "
        "yönetin)."
    ),
    "Module produced no checks": "Modül hiç denetim üretmedi",
    # defender
    "Defender quick scan found threats": "Defender hızlı taraması tehdit buldu",
    "MpCmdRun reported detections during the on-demand quick scan.": (
        "MpCmdRun isteğe bağlı hızlı taramada tespitler bildirdi."
    ),
    "MpCmdRun exit code 2 means threats were detected. Details are in Defender's protection "
    "history (see the threat history check).": "MpCmdRun çıkış kodu 2 tehdit tespit edildiği "
    "anlamına gelir. Ayrıntılar Defender koruma geçmişindedir (tehdit geçmişi denetimine "
    "bakın).",
    "Review Windows Security > Protection history.": (
        "Windows Güvenliği > Koruma geçmişi'ni inceleyin."
    ),
    "Unresolved threat: {0}": "Çözülmemiş tehdit: {0}",
    "Microsoft Defender reports {0} with status '{1}'.": (
        "Microsoft Defender {0} tehdidini '{1}' durumuyla bildiriyor."
    ),
    "Detected by Microsoft Defender (threat id {0}); remediation status: {1}. First detected "
    "{2}.": "Microsoft Defender tarafından tespit edildi (tehdit kimliği {0}); temizleme "
    "durumu: {1}. İlk tespit {2}.",
    "Open Windows Security > Protection history and remediate; isolate the host if the threat "
    "executed.": "Windows Güvenliği > Koruma geçmişi'ni açıp temizleyin; tehdit çalıştıysa "
    "bilgisayarı ağdan yalıtın.",
    "Previously remediated threat: {0}": "Daha önce temizlenmiş tehdit: {0}",
    "{0} was {1} by Microsoft Defender.": "{0}, Microsoft Defender tarafından işlendi ({1}).",
    "Past detections can indicate risky behaviour or a source of reinfection, but the threat "
    "itself was handled.": "Geçmiş tespitler riskli davranışa veya yeniden bulaşma kaynağına "
    "işaret edebilir, ancak tehdidin kendisi giderildi.",
    "Review how the threat arrived.": "Tehdidin nasıl geldiğini inceleyin.",
    # defender rules
    "Expected: {0}.": "Beklenen: {0}.",
    "Observed: {0}.": "Gözlenen: {0}.",
    "Defender security intelligence is out of date": "Defender güvenlik zekası güncel değil",
    "Defender normally updates several times a day; old signatures miss new malware.": (
        "Defender normalde günde birkaç kez güncellenir; eski imzalar yeni zararlıları kaçırır."
    ),
    "Update security intelligence (Windows Update or offline definition package).": (
        "Güvenlik zekasını güncelleyin (Windows Update veya çevrim dışı tanım paketi)."
    ),
    "No recent Defender scan": "Yakın zamanda Defender taraması yok",
    "Scheduled scans find dormant malware that real-time protection did not see.": (
        "Zamanlanmış taramalar gerçek zamanlı korumanın görmediği uyuyan zararlıları bulur."
    ),
    "Check the scheduled scan configuration or run a quick scan.": (
        "Zamanlanmış tarama yapılandırmasını denetleyin veya hızlı tarama çalıştırın."
    ),
    "Microsoft Defender is in passive mode": "Microsoft Defender pasif modda",
    "Another antivirus is primary. ALBIZ cannot assess that product's health; Defender "
    "real-time checks are not applicable in this mode.": "Birincil antivirüs başka bir ürün. "
    "ALBIZ o ürünün sağlığını değerlendiremez; Defender gerçek zamanlı denetimleri bu modda "
    "uygulanamaz.",
    "Verify the health of the primary antivirus product with its own tools.": (
        "Birincil antivirüs ürününün sağlığını kendi araçlarıyla doğrulayın."
    ),
    "Microsoft Defender Antivirus is disabled": "Microsoft Defender Antivirüs devre dışı",
    "Without an active antivirus, known malware is not blocked.": (
        "Etkin bir antivirüs olmadan bilinen zararlılar engellenmez."
    ),
    "Enable Microsoft Defender Antivirus, or confirm another antivirus is active.": (
        "Microsoft Defender Antivirüs'ü etkinleştirin veya başka bir antivirüsün etkin olduğunu "
        "doğrulayın."
    ),
    "Real-time protection is turned off": "Gerçek zamanlı koruma kapalı",
    "Files are not scanned when opened or executed, so malware can run unnoticed.": (
        "Dosyalar açılırken veya çalıştırılırken taranmaz; zararlılar fark edilmeden çalışabilir."
    ),
    "Turn on real-time protection in Windows Security.": (
        "Windows Güvenliği'nde gerçek zamanlı korumayı açın."
    ),
    "Tamper protection is off": "Kurcalama koruması kapalı",
    "Malware or users with admin rights can silently disable Defender settings.": (
        "Zararlılar veya yönetici haklı kullanıcılar Defender ayarlarını sessizce kapatabilir."
    ),
    "Turn on tamper protection in Windows Security (or via your management tool).": (
        "Windows Güvenliği'nde (veya yönetim aracınızla) kurcalama korumasını açın."
    ),
    "Cloud-delivered protection is disabled": "Bulut tabanlı koruma devre dışı",
    "Cloud protection blocks new threats within seconds, before signatures exist.": (
        "Bulut koruması yeni tehditleri, imzalar çıkmadan saniyeler içinde engeller."
    ),
    "Enable cloud-delivered protection in Windows Security.": (
        "Windows Güvenliği'nde bulut tabanlı korumayı etkinleştirin."
    ),
    "Potentially unwanted app (PUA) blocking is off": (
        "İstenmeyebilecek uygulama (PUA) engelleme kapalı"
    ),
    "Adware, bundlers and similar unwanted software are not blocked.": (
        "Reklam yazılımları, paketleyiciler ve benzeri istenmeyen yazılımlar engellenmiyor."
    ),
    "Enable PUA protection (reputation-based protection in Windows Security).": (
        "PUA korumasını etkinleştirin (Windows Güvenliği'nde itibar tabanlı koruma)."
    ),
    "Broad or high-risk Defender exclusions": "Geniş veya yüksek riskli Defender dışlamaları",
    "Malware placed in or launched through an excluded location is never scanned. Confidence "
    "is medium because some exclusions are deliberate.": "Dışlanan bir konuma konan veya "
    "oradan başlatılan zararlı hiç taranmaz. Bazı dışlamalar bilinçli olduğu için güven orta.",
    "Review each exclusion with its owner; narrow or remove it.": (
        "Her dışlamayı sahibiyle gözden geçirin; daraltın veya kaldırın."
    ),
    "Defender exclusions are configured": "Defender dışlamaları yapılandırılmış",
    "No exclusion matched a high-risk pattern.": (
        "Hiçbir dışlama yüksek riskli bir kalıpla eşleşmedi."
    ),
    "Review exclusions periodically.": "Dışlamaları düzenli olarak gözden geçirin.",
    "Real-time protection components are disabled": "Gerçek zamanlı koruma bileşenleri devre dışı",
    "Each disabled component removes a layer of protection.": (
        "Devre dışı her bileşen bir koruma katmanını kaldırır."
    ),
    "Re-enable the listed components (check Group Policy if they revert).": (
        "Listelenen bileşenleri yeniden etkinleştirin (geri dönüyorlarsa Grup İlkesi'ni "
        "denetleyin)."
    ),
    # event log
    "The {0} event log was cleared": "{0} olay günlüğü temizlendi",
    "Event {0} (log cleared) occurred {1} time(s) in the last {2} days.": (
        "Olay {0} (günlük temizlendi) son {2} günde {1} kez gerçekleşti."
    ),
    "Attackers clear logs to hide their tracks. Administrators sometimes clear logs "
    "legitimately; check who did it and when.": "Saldırganlar izlerini gizlemek için günlükleri "
    "temizler. Yöneticiler de bazen meşru olarak temizler; kimin ve ne zaman yaptığını "
    "denetleyin.",
    "Confirm the clearing was authorized; if not, treat the host as potentially compromised.": (
        "Temizlemenin yetkili olduğunu doğrulayın; değilse bilgisayarı ele geçirilmiş olabilir "
        "kabul edin."
    ),
    "{0} failed logon attempts": "{0} başarısız oturum açma denemesi",
    "{0} failed logons (event 4625) in {1} days; most targeted: {2}.": (
        "{1} günde {0} başarısız oturum açma (olay 4625); en çok hedeflenen: {2}."
    ),
    "{0}+ failures can indicate password guessing, or simply a stale saved password "
    "somewhere.": "{0}+ başarısızlık parola tahminine ya da bir yerde kayıtlı eski bir parolaya "
    "işaret edebilir.",
    "Check the source addresses and accounts; enable account lockout and restrict remote "
    "logon.": "Kaynak adresleri ve hesapları denetleyin; hesap kilitlemeyi etkinleştirip uzak "
    "oturum açmayı kısıtlayın.",
    "An account was added to the local Administrators group": (
        "Yerel Administrators grubuna bir hesap eklendi"
    ),
    "Event 4732 at {0}: {1} added by {2}.": "Olay 4732, {0}: {1}, {2} tarafından eklendi.",
    "Granting administrator rights is a normal admin task and also a common attacker step after "
    "initial access.": "Yönetici hakkı vermek olağan bir yönetim işidir ve aynı zamanda ilk "
    "erişimden sonra yaygın bir saldırgan adımıdır.",
    "Confirm the change was planned.": "Değişikliğin planlı olduğunu doğrulayın.",
    "{0} local account(s) created recently": "Yakın zamanda {0} yerel hesap oluşturuldu",
    "Listed for review; new accounts are expected after setup.": (
        "İnceleme için listelendi; kurulumdan sonra yeni hesaplar beklenir."
    ),
    "Confirm each account is known.": "Her hesabın bilindiğini doğrulayın.",
    "New service installed: {0}": "Yeni hizmet kuruldu: {0}",
    "Event 7045 at {0}: service image {1}.": "Olay 7045, {0}: hizmet dosyası {1}.",
    "Verify the service and its binary.": "Hizmeti ve çalıştırılabilir dosyasını doğrulayın.",
    "Defender protection was turned off recently": "Defender koruması yakın zamanda kapatıldı",
    "{0} event(s) 5001/5010/5012 (real-time protection or scanning disabled) in {1} days.": (
        "{1} günde {0} adet 5001/5010/5012 olayı (gerçek zamanlı koruma veya tarama devre dışı)."
    ),
    "Malware often disables antivirus first. Users also switch it off temporarily; the Defender "
    "health module shows the current state.": "Zararlı yazılımlar çoğu zaman önce antivirüsü "
    "kapatır. Kullanıcılar da geçici olarak kapatabilir; güncel durumu Defender sağlığı "
    "modülü gösterir.",
    "Find out who disabled protection and why.": "Korumayı kimin ve neden kapattığını öğrenin.",
    # file integrity
    "Windows system file is not validly signed: {0}": (
        "Windows sistem dosyası geçerli imzalı değil: {0}"
    ),
    "{0}: Authenticode status {1}.": "{0}: Authenticode durumu {1}.",
    "Windows system binaries are always signed by Microsoft (directly or via catalog). "
    "Observed: {0}. The file may have been replaced or patched.": "Windows sistem dosyaları "
    "her zaman Microsoft tarafından imzalanır (doğrudan veya katalogla). Gözlenen: {0}. Dosya "
    "değiştirilmiş veya yamalanmış olabilir.",
    "Run 'sfc /scannow' as administrator and scan the system with Microsoft Defender (offline "
    "scan).": "Yönetici olarak 'sfc /scannow' çalıştırın ve sistemi Microsoft Defender ile "
    "tarayın (çevrim dışı tarama).",
    "Hosts file redirects security or update sites": (
        "Hosts dosyası güvenlik veya güncelleme sitelerini yönlendiriyor"
    ),
    "Redirecting Microsoft, update or antivirus domains to another address can feed fake "
    "content or block protection. Some corporate proxies do this deliberately.": "Microsoft, "
    "güncelleme veya antivirüs alan adlarını başka bir adrese yönlendirmek sahte içerik "
    "sunabilir veya korumayı engelleyebilir. Bazı kurumsal vekil sunucular bunu bilerek yapar.",
    "Remove the entries unless your IT department added them.": (
        "BT biriminiz eklemediyse girdileri kaldırın."
    ),
    "Hosts file blocks security or update sites": (
        "Hosts dosyası güvenlik veya güncelleme sitelerini engelliyor"
    ),
    "Blocking update or antivirus domains stops protection updates; malware does this, but so "
    "do some privacy and anti-telemetry tools.": "Güncelleme veya antivirüs alan adlarını "
    "engellemek koruma güncellemelerini durdurur; zararlı yazılımlar bunu yapar, bazı gizlilik "
    "ve telemetri karşıtı araçlar da.",
    "Remove the entries unless you added them on purpose.": (
        "Bilerek eklemediyseniz girdileri kaldırın."
    ),
    "{0} critical file(s) changed since the last baseline": (
        "Son temel çizgiden bu yana {0} kritik dosya değişti"
    ),
    "The Windows build is unchanged, so updates are a less likely cause. The signature check "
    "above shows whether the new files are genuine.": "Windows derlemesi değişmedi, bu yüzden "
    "güncellemeler daha az olası bir neden. Yukarıdaki imza denetimi yeni dosyaların gerçek "
    "olup olmadığını gösterir.",
    "Review the changed files; if their signatures are valid, the change is probably a "
    "servicing update.": "Değişen dosyaları inceleyin; imzaları geçerliyse değişiklik büyük "
    "olasılıkla bir bakım güncellemesidir.",
    "{0} has been replaced by {1}": "{0}, {1} ile değiştirilmiş",
    "{0} has the same SHA-256 as {1}.": "{0}, {1} ile aynı SHA-256 değerine sahip.",
    "Replacing an accessibility tool with a shell gives anyone at the logon screen a SYSTEM "
    "command prompt without a password.": "Bir erişilebilirlik aracını komut kabuğuyla "
    "değiştirmek, oturum açma ekranındaki herkese parolasız SYSTEM komut istemi verir.",
    "Treat the host as compromised: restore the file (sfc /scannow), reset credentials and "
    "investigate.": "Bilgisayarı ele geçirilmiş kabul edin: dosyayı geri yükleyin (sfc "
    "/scannow), kimlik bilgilerini sıfırlayın ve araştırın.",
    # inventory
    "No antivirus registered with Windows Security Center": (
        "Windows Güvenlik Merkezi'nde kayıtlı antivirüs yok"
    ),
    "Security Center reports no antivirus product on this workstation.": (
        "Güvenlik Merkezi bu iş istasyonunda antivirüs ürünü bildirmiyor."
    ),
    "Workstations are expected to have an antivirus registered. Confidence is medium because "
    "some managed products do not register with Security Center.": "İş istasyonlarında kayıtlı "
    "bir antivirüs beklenir. Bazı yönetilen ürünler Güvenlik Merkezi'ne kaydolmadığı için güven "
    "orta.",
    "Verify antivirus protection; enable Microsoft Defender if no other product is in use.": (
        "Antivirüs korumasını doğrulayın; başka ürün yoksa Microsoft Defender'ı etkinleştirin."
    ),
    "Low free space on system volume": "Sistem biriminde boş alan az",
    "{0} has {1}% free space.": "{0} biriminde %{1} boş alan var.",
    "Expected at least {0}% free on the system volume; observed {1}%. Low space can block "
    "security updates, definition updates and event logging.": "Sistem biriminde en az %{0} "
    "boş alan beklenir; gözlenen %{1}. Az alan güvenlik güncellemelerini, tanım "
    "güncellemelerini ve olay günlüğünü engelleyebilir.",
    "Free disk space or extend the system volume.": (
        "Disk alanı açın veya sistem birimini genişletin."
    ),
    # malware
    "Known-bad file hash: {0}": "Bilinen zararlı dosya özeti: {0}",
    "{0} has the SHA-256 of indicator {1}.": "{0}, {1} göstergesinin SHA-256 değerine sahip.",
    "An exact SHA-256 match against a trusted indicator list means the file is byte-for-byte "
    "identical to a known-bad sample.": "Güvenilir bir gösterge listesiyle tam SHA-256 "
    "eşleşmesi, dosyanın bilinen zararlı bir örnekle bayt bayt aynı olduğu anlamına gelir.",
    "Do not open the file. Quarantine it with Microsoft Defender and investigate how it "
    "arrived.": "Dosyayı açmayın. Microsoft Defender ile karantinaya alın ve nasıl geldiğini "
    "araştırın.",
    "{0} unsigned executable(s) in download/temp folders": (
        "İndirme/geçici klasörlerde {0} imzasız çalıştırılabilir dosya"
    ),
    "Executables without a digital signature were found in user-writable staging locations.": (
        "Kullanıcının yazabildiği ara konumlarda dijital imzası olmayan çalıştırılabilir "
        "dosyalar bulundu."
    ),
    "Many legitimate installers are unsigned, so this is not a threat by itself; it lists "
    "files worth knowing about.": "Birçok meşru kurulum dosyası imzasızdır; bu tek başına "
    "tehdit değildir, bilinmesi gereken dosyaları listeler.",
    "Remove executables you do not recognise or no longer need.": (
        "Tanımadığınız veya artık ihtiyaç duymadığınız çalıştırılabilir dosyaları kaldırın."
    ),
    "YARA rule {0} matched {1}.": "YARA kuralı {0}, {1} ile eşleşti.",
    "Rule '{0}' ({1}) matched at offsets {2}. Rule kind: {3}. A rule match is not proof of "
    "infection unless the rule is a confirmed detection.": "'{0}' kuralı ({1}) {2} "
    "konumlarında eşleşti. Kural türü: {3}. Kural doğrulanmış bir tespit değilse eşleşme "
    "bulaşma kanıtı değildir.",
    "Do not open the file. Verify its origin; submit it to Microsoft Defender or your security "
    "team for analysis.": "Dosyayı açmayın. Kaynağını doğrulayın; analiz için Microsoft "
    "Defender'a veya güvenlik ekibinize gönderin.",
    "Expected: a valid signature from a trusted publisher. Observed: {0}. A hash mismatch means "
    "the file was modified after signing.": "Beklenen: güvenilir bir yayıncının geçerli imzası. "
    "Gözlenen: {0}. Özet uyuşmazlığı dosyanın imzalandıktan sonra değiştirildiği anlamına "
    "gelir.",
    "Do not run it. Obtain the file again from the vendor and compare hashes.": (
        "Çalıştırmayın. Dosyayı üreticiden yeniden edinip özetleri karşılaştırın."
    ),
    # network
    "Program in a temporary/download folder uses the network: {0}": (
        "Geçici/indirme klasöründeki program ağı kullanıyor: {0}"
    ),
    "{0} has a {1} connection.": "{0} için {1} bağlantısı var.",
    "Installers download from Temp legitimately; persistent network activity from these "
    "folders deserves a look.": "Kurulum dosyaları Temp'ten meşru olarak indirme yapar; bu "
    "klasörlerden süren ağ etkinliği incelemeye değer.",
    "Verify the program and the remote address.": "Programı ve uzak adresi doğrulayın.",
    "Windows Firewall is off for the {0} profile": "Windows Güvenlik Duvarı {0} profilinde kapalı",
    "The {0} firewall profile is disabled.": "{0} güvenlik duvarı profili devre dışı.",
    "Expected: enabled. Observed: disabled. Without the firewall, every listening service is "
    "reachable from that network type. (A third-party firewall may be in use; check Registered "
    "security products.)": "Beklenen: etkin. Gözlenen: devre dışı. Güvenlik duvarı olmadan "
    "dinleyen her hizmete o ağ türünden erişilebilir. (Üçüncü taraf bir güvenlik duvarı "
    "kullanılıyor olabilir; Kayıtlı güvenlik ürünlerine bakın.)",
    "Turn the profile on in Windows Security > Firewall.": (
        "Profili Windows Güvenliği > Güvenlik duvarı bölümünden açın."
    ),
    "{0} is listening on the network (port {1})": "{0} ağda dinliyor (bağlantı noktası {1})",
    "{0} accepts {1} connections on {2}:{3}.": "{0}, {2}:{3} üzerinde {1} bağlantıları kabul "
    "ediyor.",
    "{0} is rarely needed on a workstation and is a frequent attack target. The firewall may "
    "still block it; firewall rules were not evaluated.": "{0} bir iş istasyonunda nadiren "
    "gerekir ve sık bir saldırı hedefidir. Güvenlik duvarı yine de engelliyor olabilir; "
    "güvenlik duvarı kuralları değerlendirilmedi.",
    "Stop the service if it is not needed, or limit it to localhost or specific addresses.": (
        "Gerekmiyorsa hizmeti durdurun veya localhost ya da belirli adreslerle sınırlayın."
    ),
    "Firewall allows inbound connections by default ({0})": (
        "Güvenlik duvarı gelen bağlantılara varsayılan olarak izin veriyor ({0})"
    ),
    "The {0} profile's default inbound action is Allow.": (
        "{0} profilinin varsayılan gelen işlemi İzin Ver."
    ),
    "Expected: Block (only explicitly allowed traffic). Observed: Allow.": (
        "Beklenen: Engelle (yalnızca açıkça izin verilen trafik). Gözlenen: İzin Ver."
    ),
    "Set the default inbound action back to Block.": (
        "Varsayılan gelen işlemi yeniden Engelle olarak ayarlayın."
    ),
    # processes
    "System process name outside Windows folder: {0}": (
        "Windows klasörü dışında sistem işlemi adı: {0}"
    ),
    "PID {0} is named like a Windows component but runs from {1}.": (
        "PID {0} bir Windows bileşeni gibi adlandırılmış ama {1} konumundan çalışıyor."
    ),
    "Expected: {0} inside the Windows folder. Observed: {1}. Malware often borrows system "
    "process names to blend in.": "Beklenen: Windows klasörü içinde {0}. Gözlenen: {1}. "
    "Zararlı yazılımlar göze batmamak için sık sık sistem işlemi adlarını kullanır.",
    "Check the file's signature and origin; scan it with Microsoft Defender. Do not end the "
    "process before collecting details.": "Dosyanın imzasını ve kaynağını denetleyin; "
    "Microsoft Defender ile tarayın. Ayrıntıları toplamadan işlemi sonlandırmayın.",
    "Process name resembles {0}: {1}": "İşlem adı {0} adına benziyor: {1}",
    "PID {0} has a name one character away from {1}.": (
        "PID {0} adı {1} adından yalnızca bir karakter farklı."
    ),
    "Look-alike names (for example svch0st.exe) are a common disguise, but coincidences "
    "happen.": "Benzer adlar (örneğin svch0st.exe) yaygın bir kılıktır, ama tesadüfler de olur.",
    "Verify what the program is and where it came from.": (
        "Programın ne olduğunu ve nereden geldiğini doğrulayın."
    ),
    "Process running from a temporary/download folder: {0}": (
        "Geçici/indirme klasöründen çalışan işlem: {0}"
    ),
    "PID {0} runs from {1}.": "PID {0}, {1} konumundan çalışıyor.",
    "Installers legitimately run from Temp and Downloads, but malware is also commonly launched "
    "from these user-writable folders.": "Kurulum dosyaları Temp ve İndirilenler'den meşru "
    "olarak çalışır, ama zararlı yazılımlar da sık sık bu kullanıcının yazabildiği klasörlerden "
    "başlatılır.",
    "Confirm the program is expected (for example an installer you started).": (
        "Programın beklendiğini doğrulayın (örneğin sizin başlattığınız bir kurulum)."
    ),
    "Suspicious command line: {0}": "Şüpheli komut satırı: {0}",
    "PID {0} ({1}) matches: {2}.": "PID {0} ({1}) eşleşiyor: {2}.",
    "These command-line patterns are typical of script-based attacks (living off the land). "
    "Administrators use some of them too.": "Bu komut satırı kalıpları betik tabanlı "
    "saldırılara (living off the land) özgüdür. Yöneticiler de bazılarını kullanır.",
    "Identify who started the process (parent PID in evidence) and whether it is expected.": (
        "İşlemi kimin başlattığını (kanıttaki üst PID) ve beklenip beklenmediğini belirleyin."
    ),
    "Expected: a valid signature from a trusted publisher. Observed: {0}.": (
        "Beklenen: güvenilir bir yayıncının geçerli imzası. Gözlenen: {0}."
    ),
    "Scan the file with Microsoft Defender and verify its origin.": (
        "Dosyayı Microsoft Defender ile tarayın ve kaynağını doğrulayın."
    ),
    # security configuration
    "User Account Control is disabled": "Kullanıcı Hesabı Denetimi (UAC) devre dışı",
    "Expected EnableLUA=1, observed 0. Every program an administrator starts gets full rights "
    "without a prompt.": "Beklenen EnableLUA=1, gözlenen 0. Bir yöneticinin başlattığı her "
    "program onay sorulmadan tam hak alır.",
    "SMBv1 is enabled ({0})": "SMBv1 etkin ({0})",
    "SMBv1 is obsolete and was used by WannaCry and NotPetya. Microsoft removes it by default "
    "on current Windows versions.": "SMBv1 eskidir; WannaCry ve NotPetya tarafından kullanıldı. "
    "Microsoft güncel Windows sürümlerinde varsayılan olarak kaldırır.",
    "Remote Desktop accepts connections without NLA": (
        "Uzak Masaüstü NLA olmadan bağlantı kabul ediyor"
    ),
    "Without Network Level Authentication the logon screen is exposed to anyone who can reach "
    "the port (BlueKeep-class attacks, brute force).": "Ağ Düzeyinde Kimlik Doğrulama olmadan "
    "oturum açma ekranı bağlantı noktasına ulaşabilen herkese açıktır (BlueKeep sınıfı "
    "saldırılar, kaba kuvvet).",
    "Secure Boot is not available (legacy BIOS boot)": (
        "Güvenli Önyükleme kullanılamıyor (eski BIOS önyüklemesi)"
    ),
    "The system does not report a UEFI Secure Boot state, so boot-level malware (bootkits) is "
    "not blocked by firmware.": "Sistem bir UEFI Güvenli Önyükleme durumu bildirmiyor; bu "
    "yüzden önyükleme düzeyindeki zararlılar (bootkit) donanım yazılımınca engellenmiyor.",
    "System drive {0} is not protected by BitLocker": (
        "Sistem sürücüsü {0} BitLocker ile korunmuyor"
    ),
    "Anyone with physical access (lost or stolen device) can read the disk.": (
        "Fiziksel erişimi olan herkes (kayıp veya çalıntı cihaz) diski okuyabilir."
    ),
    "WDigest stores logon passwords in memory": "WDigest oturum parolalarını bellekte tutuyor",
    "Expected 0 (default since Windows 8.1). With 1, plaintext passwords can be dumped from "
    "LSASS memory; attackers set this on purpose.": "Beklenen 0 (Windows 8.1'den beri "
    "varsayılan). 1 olduğunda düz metin parolalar LSASS belleğinden çekilebilir; saldırganlar "
    "bunu bilerek ayarlar.",
    "LSA protection is not configured": "LSA koruması yapılandırılmamış",
    "LSA protection makes credential theft from LSASS harder. Some Windows 11 systems enable "
    "it through other mechanisms that are not visible here, hence medium confidence.": "LSA "
    "koruması LSASS'tan kimlik bilgisi hırsızlığını zorlaştırır. Bazı Windows 11 sistemleri "
    "bunu burada görünmeyen başka yollarla etkinleştirir; bu yüzden güven orta.",
    "PowerShell 2.0 engine is installed": "PowerShell 2.0 altyapısı kurulu",
    "PowerShell 2.0 lacks script-block logging and AMSI; attackers use 'powershell -version 2' "
    "to evade detection.": "PowerShell 2.0'da betik bloğu günlüğü ve AMSI yoktur; saldırganlar "
    "tespitten kaçmak için 'powershell -version 2' kullanır.",
    "LLMNR name resolution is enabled": "LLMNR ad çözümlemesi etkin",
    "On shared networks an attacker can answer LLMNR queries and capture password hashes "
    "(Responder-style attacks). Default is enabled.": "Paylaşılan ağlarda bir saldırgan LLMNR "
    "sorgularını yanıtlayıp parola özetlerini yakalayabilir (Responder tarzı saldırılar). "
    "Varsayılan: etkin.",
    "UAC elevates administrators without prompting": "UAC yöneticileri sormadan yükseltiyor",
    "Expected a consent prompt (5 = default), observed 0: malware running as an administrator "
    "can elevate silently.": "Beklenen bir onay istemi (5 = varsayılan), gözlenen 0: yönetici "
    "olarak çalışan zararlı yazılım sessizce yükselebilir.",
    "Remote Desktop is enabled": "Uzak Masaüstü etkin",
    "RDP is on, with NLA. Fine if it is used; otherwise it is unnecessary attack surface.": (
        "RDP açık, NLA ile. Kullanılıyorsa sorun yok; aksi halde gereksiz saldırı yüzeyidir."
    ),
    "Secure Boot is turned off": "Güvenli Önyükleme kapalı",
    "Expected 1, observed 0. Unsigned boot loaders can run before Windows and its defenses "
    "start.": "Beklenen 1, gözlenen 0. İmzasız önyükleyiciler Windows ve savunmaları "
    "başlamadan önce çalışabilir.",
    "Turn UAC back on (requires a restart).": "UAC'yi yeniden açın (yeniden başlatma gerekir).",
    "Remove the 'SMB 1.0/CIFS File Sharing Support' feature.": (
        "'SMB 1.0/CIFS Dosya Paylaşımı Desteği' özelliğini kaldırın."
    ),
    "Require Network Level Authentication for Remote Desktop.": (
        "Uzak Masaüstü için Ağ Düzeyinde Kimlik Doğrulamayı zorunlu kılın."
    ),
    "Switch to UEFI boot with Secure Boot if the hardware allows.": (
        "Donanım izin veriyorsa Güvenli Önyüklemeli UEFI önyüklemesine geçin."
    ),
    "Turn on BitLocker (or Device Encryption) and back up the recovery key.": (
        "BitLocker'ı (veya Cihaz Şifrelemeyi) açın ve kurtarma anahtarını yedekleyin."
    ),
    "Set UseLogonCredential to 0 and investigate who changed it.": (
        "UseLogonCredential değerini 0 yapın ve kimin değiştirdiğini araştırın."
    ),
    "Enable 'Local Security Authority protection' in Windows Security > Device security > Core "
    "isolation.": "Windows Güvenliği > Cihaz güvenliği > Çekirdek yalıtımı bölümünde 'Yerel "
    "Güvenlik Yetkilisi koruması'nı etkinleştirin.",
    "Remove the 'Windows PowerShell 2.0' optional feature.": (
        "'Windows PowerShell 2.0' isteğe bağlı özelliğini kaldırın."
    ),
    "Enable the Group Policy 'Turn off multicast name resolution'.": (
        "'Çok noktaya yayın ad çözümlemesini kapat' Grup İlkesi'ni etkinleştirin."
    ),
    "Set UAC to at least 'Notify me only when apps try to make changes'.": (
        "UAC'yi en az 'Yalnızca uygulamalar değişiklik yapmaya çalıştığında bana bildir' "
        "düzeyine ayarlayın."
    ),
    "Turn Remote Desktop off if nobody connects to this PC.": (
        "Bu bilgisayara kimse bağlanmıyorsa Uzak Masaüstü'nü kapatın."
    ),
    "Enable Secure Boot in the UEFI firmware settings.": (
        "UEFI donanım yazılımı ayarlarında Güvenli Önyüklemeyi etkinleştirin."
    ),
    # server profile
    "The Spooler service is {0} (start type {1}).": (
        "Yazdırma Biriktiricisi hizmeti {0} (başlangıç türü {1})."
    ),
    "The spooler has a long history of remote code execution and privilege escalation flaws "
    "(PrintNightmare). Microsoft recommends disabling it on domain controllers and servers that "
    "do not print.": "Biriktiricinin uzun bir uzaktan kod çalıştırma ve yetki yükseltme açığı "
    "geçmişi vardır (PrintNightmare). Microsoft etki alanı denetleyicilerinde ve yazdırma "
    "yapmayan sunucularda devre dışı bırakılmasını önerir.",
    "Stop the Print Spooler service and set it to Disabled if printing is not needed.": (
        "Yazdırma gerekmiyorsa Yazdırma Biriktiricisi hizmetini durdurup Devre Dışı yapın."
    ),
    "SMB signing is not required": "SMB imzalama zorunlu değil",
    "RequireSecuritySignature is not 1 on the SMB server.": (
        "SMB sunucusunda RequireSecuritySignature 1 değil."
    ),
    "Without mandatory signing, attackers on the network can relay or tamper with SMB sessions "
    "(NTLM relay).": "Zorunlu imzalama olmadan ağdaki saldırganlar SMB oturumlarını aktarabilir "
    "veya kurcalayabilir (NTLM relay).",
    "Enable 'Microsoft network server: Digitally sign communications (always)'.": (
        "'Microsoft ağ sunucusu: İletişimleri dijital olarak imzala (her zaman)' ilkesini "
        "etkinleştirin."
    ),
    "LM or NTLMv1 authentication is allowed": "LM veya NTLMv1 kimlik doğrulamasına izin veriliyor",
    "LmCompatibilityLevel is {0}.": "LmCompatibilityLevel değeri {0}.",
    "Expected 3 or higher (NTLMv2 only; 5 recommended). LM and NTLMv1 responses can be cracked "
    "quickly.": "Beklenen 3 veya üstü (yalnızca NTLMv2; 5 önerilir). LM ve NTLMv1 yanıtları "
    "hızla kırılabilir.",
    "Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. "
    "Refuse LM & NTLM'.": "'Ağ güvenliği: LAN Manager kimlik doğrulama düzeyi' ilkesini "
    "'Yalnızca NTLMv2 yanıtı gönder. LM ve NTLM'yi reddet' olarak ayarlayın.",
    "LDAP signing is not required on this domain controller": (
        "Bu etki alanı denetleyicisinde LDAP imzalama zorunlu değil"
    ),
    "LDAPServerIntegrity is not 2.": "LDAPServerIntegrity 2 değil.",
    "Unsigned LDAP binds can be relayed or modified in transit.": (
        "İmzasız LDAP bağlamaları aktarılabilir veya yolda değiştirilebilir."
    ),
    "Set 'Domain controller: LDAP server signing requirements' to 'Require signing' after "
    "checking client compatibility.": "İstemci uyumluluğunu denetledikten sonra 'Etki alanı "
    "denetleyicisi: LDAP sunucusu imzalama gereksinimleri' ilkesini 'İmzalama gerektir' yapın.",
    "{0} non-default file share(s)": "Varsayılan dışı {0} dosya paylaşımı",
    "Listed for review. Share and NTFS permissions were not evaluated.": (
        "İnceleme için listelendi. Paylaşım ve NTFS izinleri değerlendirilmedi."
    ),
    "Confirm each share is needed and that 'Everyone' does not have write access.": (
        "Her paylaşımın gerekli olduğunu ve 'Everyone' grubunun yazma izni olmadığını doğrulayın."
    ),
    # startup and persistence
    "Autostart entry runs a suspicious command: {0}": (
        "Otomatik başlatma girdisi şüpheli bir komut çalıştırıyor: {0}"
    ),
    "{0} entry '{1}' matches: {2}.": "{0} girdisi '{1}' eşleşiyor: {2}.",
    "An entry that starts automatically and runs encoded or downloaded script code is a common "
    "persistence technique.": "Otomatik başlayıp kodlanmış veya indirilmiş betik kodu "
    "çalıştıran bir girdi yaygın bir kalıcılık tekniğidir.",
    "Identify who created the entry; disable it only after confirming it is not needed (Phase "
    "11 will offer guided removal).": "Girdiyi kimin oluşturduğunu belirleyin; yalnızca "
    "gerekmediğini doğruladıktan sonra devre dışı bırakın (Aşama 11 yönlendirmeli kaldırma "
    "sunacak).",
    "Autostart entry runs from a temporary/download folder: {0}": (
        "Otomatik başlatma girdisi geçici/indirme klasöründen çalışıyor: {0}"
    ),
    "{0} entry '{1}' starts {2}.": "{0} girdisi '{1}', {2} dosyasını başlatıyor.",
    "Legitimate software installs into Program Files; programs that start automatically from "
    "Temp or Downloads are unusual.": "Meşru yazılımlar Program Files'a kurulur; Temp veya "
    "İndirilenler'den otomatik başlayan programlar olağan dışıdır.",
    "Service path with spaces is not quoted: {0}": "Boşluk içeren hizmet yolu tırnaksız: {0}",
    "Service '{0}' image path is {1}.": "'{0}' hizmetinin dosya yolu {1}.",
    "Windows tries each space-separated prefix of an unquoted path. If a user can write to one "
    "of those folders, they can run code as the service account. Folder permissions were not "
    "checked, hence medium confidence.": "Windows tırnaksız bir yolun boşlukla ayrılmış her "
    "önekini dener. Bir kullanıcı bu klasörlerden birine yazabiliyorsa hizmet hesabı olarak kod "
    "çalıştırabilir. Klasör izinleri denetlenmedi; bu yüzden güven orta.",
    "Ask the vendor for an update, or quote the ImagePath value.": (
        "Üreticiden güncelleme isteyin veya ImagePath değerini tırnak içine alın."
    ),
    "Winlogon {0} runs an additional program": "Winlogon {0} ek bir program çalıştırıyor",
    "Winlogon {0} is '{1}'.": "Winlogon {0} değeri '{1}'.",
    "Expected: only {0}. Observed extra: {1}. Adding programs here makes them run at every "
    "logon.": "Beklenen: yalnızca {0}. Gözlenen ek: {1}. Buraya eklenen programlar her oturum "
    "açılışında çalışır.",
    "Verify the extra program; restore the default value if it is not required.": (
        "Ek programı doğrulayın; gerekmiyorsa varsayılan değeri geri yükleyin."
    ),
    "Program launch redirected via IFEO debugger: {0}": (
        "Program başlatma IFEO Debugger ile yönlendirilmiş: {0}"
    ),
    "Starting {0} runs '{1}' instead.": "{0} başlatıldığında onun yerine '{1}' çalışıyor.",
    "An Image File Execution Options 'Debugger' value replaces a program at launch. On "
    "accessibility tools (sticky keys, utilman) it is a well-known logon-screen backdoor; "
    "developer tools also use it legitimately.": "Image File Execution Options 'Debugger' "
    "değeri bir programı başlatılırken değiştirir. Erişilebilirlik araçlarında (yapışkan "
    "tuşlar, utilman) bilinen bir oturum açma ekranı arka kapısıdır; geliştirici araçları da "
    "meşru olarak kullanır.",
    "Confirm a developer tool set this; otherwise remove the Debugger value.": (
        "Bunu bir geliştirici aracının ayarladığını doğrulayın; aksi halde Debugger değerini "
        "kaldırın."
    ),
    "Autostart entry points to a missing file: {0}": (
        "Otomatik başlatma girdisi olmayan bir dosyayı gösteriyor: {0}"
    ),
    "{0} entry '{1}' starts {2}, which does not exist.": (
        "{0} girdisi '{1}', var olmayan {2} dosyasını başlatıyor."
    ),
    "Usually a leftover from uninstalled software. If the folder is writable, someone could "
    "place a program there that then starts automatically.": "Genellikle kaldırılmış bir "
    "yazılımdan kalıntıdır. Klasör yazılabilirse biri oraya otomatik başlayacak bir program "
    "koyabilir.",
    "Remove the entry if the software is no longer installed.": (
        "Yazılım artık kurulu değilse girdiyi kaldırın."
    ),
    # vulnerability
    "No Windows update installed for {0} days": "{0} gündür Windows güncellemesi kurulmadı",
    "The newest installed update is from {0}.": "Kurulu en yeni güncelleme {0} tarihli.",
    "Microsoft releases security updates monthly. Expected: an update within {0} days. Some "
    "update types are not listed by this source, hence medium confidence. Missing patches were "
    "not enumerated.": "Microsoft güvenlik güncellemelerini aylık yayımlar. Beklenen: {0} gün "
    "içinde bir güncelleme. Bazı güncelleme türleri bu kaynakta listelenmez; bu yüzden güven "
    "orta. Eksik yamalar tek tek sayılmadı.",
    "Open Windows Update, install all available updates and restart.": (
        "Windows Update'i açın, tüm güncellemeleri kurun ve yeniden başlatın."
    ),
    "Installed updates are waiting for a restart": (
        "Kurulan güncellemeler yeniden başlatma bekliyor"
    ),
    "Security fixes are not active until the computer restarts.": (
        "Güvenlik düzeltmeleri bilgisayar yeniden başlayana kadar etkin değil."
    ),
    "Restart the computer.": "Bilgisayarı yeniden başlatın.",
    "{0} no longer receives security updates": "{0} artık güvenlik güncellemesi almıyor",
    "Every vulnerability published after the end-of-support date stays unpatched on this "
    "system.": "Destek bitiş tarihinden sonra yayımlanan her zafiyet bu sistemde yamasız kalır.",
    "Upgrade to a supported Windows release (or enrol in Extended Security Updates where "
    "available).": "Desteklenen bir Windows sürümüne yükseltin (veya mümkünse Genişletilmiş "
    "Güvenlik Güncelleştirmeleri'ne kaydolun).",
    "Unsupported software installed: {0}": "Desteklenmeyen yazılım kurulu: {0}",
    "{0} {1} is installed; vendor support ended {2}.": (
        "{0} {1} kurulu; üretici desteği {2} tarihinde bitti."
    ),
    "No security fixes are released for this product any more; known vulnerabilities stay "
    "exploitable.": "Bu ürün için artık güvenlik düzeltmesi yayımlanmıyor; bilinen zafiyetler "
    "istismar edilebilir kalır.",
    "Uninstall it, or replace it with a supported version.": (
        "Kaldırın veya desteklenen bir sürümle değiştirin."
    ),
    "{0} support ends soon": "{0} desteği yakında bitiyor",
    "{0} day(s) of security updates remain.": "{0} günlük güvenlik güncellemesi kaldı.",
    "Plan the upgrade before the end-of-support date.": (
        "Yükseltmeyi destek bitiş tarihinden önce planlayın."
    ),
    "No lifecycle record for build {0} ({1}). Support status could not be determined.": (
        "{0} derlemesi ({1}) için yaşam döngüsü kaydı yok. Destek durumu belirlenemedi."
    ),
    # check titles
    "Local user accounts": "Yerel kullanıcı hesapları",
    "Local Administrators group": "Yerel Administrators grubu",
    "Antivirus and real-time protection": "Antivirüs ve gerçek zamanlı koruma",
    "Scheduled scan history": "Zamanlanmış tarama geçmişi",
    "Protection preferences": "Koruma tercihleri",
    "Exclusions": "Dışlamalar",
    "Threat history": "Tehdit geçmişi",
    "On-demand quick scan": "İsteğe bağlı hızlı tarama",
    "Security log (logons, accounts, log clearing)": (
        "Güvenlik günlüğü (oturumlar, hesaplar, günlük temizleme)"
    ),
    "System log (new services, log clearing)": "Sistem günlüğü (yeni hizmetler, günlük temizleme)",
    "Defender operational log": "Defender işletim günlüğü",
    "Hash critical system files": "Kritik sistem dosyalarının özetleri",
    "Signatures of critical system binaries": "Kritik sistem dosyalarının imzaları",
    "Accessibility tool replacement": "Erişilebilirlik aracı değişimi",
    "Hosts file": "Hosts dosyası",
    "Comparison with previous baseline": "Önceki temel çizgiyle karşılaştırma",
    "Hardware and uptime": "Donanım ve çalışma süresi",
    "Storage": "Depolama",
    "Services": "Hizmetler",
    "Installed software": "Kurulu yazılımlar",
    "Registered security products": "Kayıtlı güvenlik ürünleri",
    "Windows Firewall profiles": "Windows Güvenlik Duvarı profilleri",
    "Listening ports and connections": "Dinleyen bağlantı noktaları ve bağlantılar",
    "Running processes": "Çalışan işlemler",
    "Signatures of non-Windows executables": "Windows dışı çalıştırılabilir dosyaların imzaları",
    "User Account Control": "Kullanıcı Hesabı Denetimi",
    "SMBv1 protocol": "SMBv1 protokolü",
    "Remote Desktop": "Uzak Masaüstü",
    "Secure Boot": "Güvenli Önyükleme",
    "BitLocker on the system drive": "Sistem sürücüsünde BitLocker",
    "Credential protection (LSA, WDigest)": "Kimlik bilgisi koruması (LSA, WDigest)",
    "PowerShell 2.0 engine": "PowerShell 2.0 altyapısı",
    "LLMNR name resolution": "LLMNR ad çözümlemesi",
    "Installed roles and features": "Kurulu roller ve özellikler",
    "Print Spooler service": "Yazdırma Biriktiricisi hizmeti",
    "SMB signing": "SMB imzalama",
    "LAN Manager authentication level": "LAN Manager kimlik doğrulama düzeyi",
    "LDAP signing (domain controllers)": "LDAP imzalama (etki alanı denetleyicileri)",
    "File shares": "Dosya paylaşımları",
    "Winlogon shell and userinit": "Winlogon shell ve userinit",
    "Image File Execution Options debuggers": "Image File Execution Options hata ayıklayıcıları",
    "Operating system support status": "İşletim sistemi destek durumu",
    "Most recent installed update": "Kurulu en yeni güncelleme",
    "Updates waiting for restart": "Yeniden başlatma bekleyen güncellemeler",
    "Software without vendor security updates": "Üretici güvenlik güncellemesi almayan yazılımlar",
    "Detection rules loaded": "Tespit kuralları yüklendi",
    "Known-bad hash lookup": "Bilinen zararlı özet araması",
    "Executable signature verification": "Çalıştırılabilir dosya imza doğrulaması",
    "File content scan (YARA)": "Dosya içeriği taraması (YARA)",
    # coverage reasons
    "domain controllers have no local accounts": "etki alanı denetleyicilerinde yerel hesap yoktur",
    "use domain tools for Domain Admins review": (
        "Domain Admins incelemesi için etki alanı araçlarını kullanın"
    ),
    "cancelled by operator": "operatör tarafından iptal edildi",
    "access denied: {0}": "erişim reddedildi: {0}",
    "Defender is in passive mode": "Defender pasif modda",
    "Defender hides exclusions from non-administrators; run ALBIZ elevated": (
        "Defender dışlamaları yönetici olmayanlardan gizler; ALBIZ'i yönetici olarak çalıştırın"
    ),
    "threat history may be incomplete without elevation": (
        "yönetici hakkı olmadan tehdit geçmişi eksik olabilir"
    ),
    "MpCmdRun exited with code {0}": "MpCmdRun {0} koduyla çıktı",
    "more than {0} matching events; only the newest were read": (
        "{0} üzerinde eşleşen olay; yalnızca en yeniler okundu"
    ),
    "some critical files could not be read": "bazı kritik dosyalar okunamadı",
    "some signatures could not be verified": "bazı imzalar doğrulanamadı",
    "signature verification is not available": "imza doğrulaması kullanılamıyor",
    "no critical binaries found": "kritik sistem dosyası bulunamadı",
    "no accessibility tools present": "erişilebilirlik aracı yok",
    "no hosts file": "hosts dosyası yok",
    "no baseline storage configured": "temel çizgi deposu yapılandırılmadı",
    "no hashes to compare": "karşılaştırılacak özet yok",
    "first scan: baseline created, nothing to compare": (
        "ilk tarama: temel çizgi oluşturuldu, karşılaştırılacak bir şey yok"
    ),
    "Windows was updated since the baseline; renewed": (
        "Windows temel çizgiden sonra güncellendi; temel çizgi yenilendi"
    ),
    "baseline could not be saved: {0}": "temel çizgi kaydedilemedi: {0}",
    "service details denied": "hizmet ayrıntılarına erişim reddedildi",
    "registry keys unreadable": "kayıt defteri anahtarları okunamıyor",
    "Windows Security Center is not available on Windows Server; Defender status is assessed by "
    "the Defender health module.": "Windows Güvenlik Merkezi Windows Server'da yoktur; "
    "Defender durumu Defender sağlığı modülünce değerlendirilir.",
    "detection rules could not be loaded": "tespit kuralları yüklenemedi",
    "no files found in the scan targets": "tarama hedeflerinde dosya bulunamadı",
    "requested folder not found: {0}": "istenen klasör bulunamadı: {0}",
    "no hash indicators available": "özet göstergesi yok",
    "not every file could be hashed": "her dosyanın özeti alınamadı",
    "signature verification is not available on this platform": (
        "bu platformda imza doğrulaması kullanılamıyor"
    ),
    "no executables found in the scan targets": (
        "tarama hedeflerinde çalıştırılabilir dosya bulunamadı"
    ),
    "owning program of some connections is hidden from non-administrators": (
        "bazı bağlantıların sahibi olan program yönetici olmayanlardan gizlidir"
    ),
    "no firewall profiles reported": "güvenlik duvarı profili bildirilmedi",
    "path or command line of some processes is hidden from non-administrators (typically system "
    "and service processes)": "bazı işlemlerin yolu veya komut satırı yönetici olmayanlardan "
    "gizlidir (genellikle sistem ve hizmet işlemleri)",
    "process list was not available": "işlem listesi alınamadı",
    "no readable non-Windows executables": "okunabilir Windows dışı çalıştırılabilir dosya yok",
    "no UEFI Secure Boot state (legacy BIOS or VM)": (
        "UEFI Güvenli Önyükleme durumu yok (eski BIOS veya sanal makine)"
    ),
    "system volume is not encryptable/reported": "sistem birimi şifrelenemiyor/bildirilmiyor",
    "Print Spooler service not installed": "Yazdırma Biriktiricisi hizmeti kurulu değil",
    "not a domain controller": "etki alanı denetleyicisi değil",
    "{0} item(s) could not be read": "{0} öğe okunamadı",
    "no entries found": "girdi bulunamadı",
    "some uninstall entries could not be read": "bazı kaldırma girdileri okunamadı",
    "support status unknown for this build/edition": (
        "bu derleme/sürüm için destek durumu bilinmiyor"
    ),
    "no installed updates were reported": "kurulu güncelleme bildirilmedi",
    "installation dates were not reported": "kurulum tarihleri bildirilmedi",
    # risk and coverage summary (application layer)
    "Relative risk {0}/100 (not a probability of infection).": (
        "Göreli risk {0}/100 (bir bulaşma olasılığı değildir)."
    ),
    "Main factors: {0}.": "Başlıca etkenler: {0}.",
    "No scored findings in the checks that completed.": (
        "Tamamlanan denetimlerde puanlanan bulgu yok."
    ),
    "Floor applied: {0}.": "Alt sınır uygulandı: {0}.",
    "a high-confidence detection sets a minimum of 70": (
        "yüksek güvenli bir tespit en az 70 puan belirler"
    ),
    "a high-confidence critical finding sets a minimum of 60": (
        "yüksek güvenli kritik bir bulgu en az 60 puan belirler"
    ),
    "{0} duplicate finding(s) counted once.": "{0} yinelenen bulgu bir kez sayıldı.",
    "Coverage {0}%: every planned check completed.": (
        "Kapsam %{0}: planlanan tüm denetimler tamamlandı."
    ),
    "Coverage {0}%.": "Kapsam %{0}.",
    "Largest gaps: {0}.": "En büyük boşluklar: {0}.",
    "Assessment confidence: {0} (based on coverage).": (
        "Değerlendirme güveni: {0} (kapsama dayalı)."
    ),
    "{0} (+{1})": "{0} (+{1})",
    "{0}: {1} ({2})": "{0}: {1} ({2})",
    # operating system lifecycle (platform layer)
    "Warning: lifecycle data is over a year old.": "Uyarı: yaşam döngüsü verisi bir yıldan eski.",
    "{0} is supported until {1}.": "{0}, {1} tarihine kadar destekleniyor.",
    "{0} reached end of support on {1}.": "{0} desteği {1} tarihinde sona erdi.",
    "{0} support ends on {1} ({2} days).": "{0} desteği {1} tarihinde bitiyor ({2} gün).",
}
