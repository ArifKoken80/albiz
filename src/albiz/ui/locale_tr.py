"""Turkish interface strings, keyed by the English source text.

Keys are the exact English literals passed to ``albiz.ui.i18n.t`` plus the
dynamic labels (enum values, module titles, verdicts) the pages translate at
run time. ``{placeholders}`` must match the English key; a test enforces it.
"""

from __future__ import annotations

TR: dict[str, str] = {
    # --- main window -------------------------------------------------------
    "About ALBIZ": "ALBIZ Hakkında",
    "Elevated": "Yönetici",
    "Not elevated": "Yönetici değil",
    "Dashboard": "Genel Bakış",
    "New Scan": "Yeni Tarama",
    "Scan Progress": "Tarama Durumu",
    "Security Findings": "Güvenlik Bulguları",
    "Risk Overview": "Risk Özeti",
    "Reports & History": "Raporlar ve Geçmiş",
    "Remediation Center": "İyileştirme Merkezi",
    "Update Center": "Güncelleme Merkezi",
    "Settings": "Ayarlar",
    "No scan active": "Etkin tarama yok",
    "Scan {id} running": "Tarama {id} sürüyor",
    "Portable Endpoint Security & Threat Assessment Platform.\nDefensive use only, on systems "
    "you are authorized to assess. ALBIZ never claims a host is completely clean; results "
    "always state their coverage and confidence.\nStatus: preview release, not "
    "production-ready.": "Taşınabilir Uç Nokta Güvenliği ve Tehdit Değerlendirme Platformu.\n"
    "Yalnızca savunma amaçlı, değerlendirme yetkiniz olan sistemlerde kullanın. ALBIZ bir "
    "bilgisayarın tamamen temiz olduğunu asla iddia etmez; sonuçlar her zaman kapsamını ve "
    "güven düzeyini belirtir.\nDurum: önizleme sürümü, üretim için hazır değil.",
    "Portable Endpoint Security": "Taşınabilir Uç Nokta Güvenliği",
    "Inspect. Detect. Defend.": "İncele. Tespit et. Savun.",
    "A scan is already running; wait for it or cancel it.": (
        "Bir tarama zaten sürüyor; bitmesini bekleyin veya iptal edin."
    ),
    "report {name}": "rapor {name}",
    "Last scan {id}: {state}": "Son tarama {id}: {state}",
    # --- dashboard ---------------------------------------------------------
    "Read-only": "Salt okunur",
    "Domain controller": "Etki alanı denetleyicisi",
    "standard user": "standart kullanıcı",
    "Overview of this host and the latest assessment.": (
        "Bu bilgisayarın ve son değerlendirmenin özeti."
    ),
    "Run self-check": "Öz denetimi çalıştır",
    "Cancel": "İptal",
    "Self-check not run.": "Öz denetim çalıştırılmadı.",
    "No data": "Veri yok",
    "Rules: {label}": "Kurallar: {label}",
    "Risk {score}/100 · {conf} confidence · {n} finding(s)": (
        "Risk {score}/100 · {conf} güven · {n} bulgu"
    ),
    "From completed checks only": "Yalnızca tamamlanan denetimlerden",
    "{p}% weighted": "%{p} ağırlıklı",
    "Running self-check…": "Öz denetim çalışıyor…",
    "Checking: {m}": "Denetleniyor: {m}",
    "elevated": "yönetici",
    "admin, not elevated": "yönetici hesabı, yükseltilmemiş",
    "Host": "Bilgisayar",
    "Operating system": "İşletim sistemi",
    "Last scan": "Son tarama",
    "Overall assessment": "Genel değerlendirme",
    "Critical findings": "Kritik bulgular",
    "High-risk findings": "Yüksek riskli bulgular",
    "Scan coverage": "Tarama kapsamı",
    "Engine / rules": "Motor / kurallar",
    "Check": "Denetim",
    "State": "Durum",
    "Detail": "Ayrıntı",
    "No scan yet": "Henüz tarama yok",
    "Run an assessment": "Bir değerlendirme çalıştırın",
    "Not assessed": "Değerlendirilmedi",
    "No scan has been performed on this host": "Bu bilgisayarda henüz tarama yapılmadı",
    "{done} / {total} checks completed": "{done} / {total} denetim tamamlandı",
    "Cancelling…": "İptal ediliyor…",
    "Self-check completed: all checks passed.": "Öz denetim tamamlandı: tüm denetimler geçti.",
    "Self-check completed with {n} incomplete check(s). See details.": (
        "Öz denetim {n} eksik denetimle tamamlandı. Ayrıntılara bakın."
    ),
    "build {n}": "derleme {n}",
    "Self-check failed: {msg}": "Öz denetim başarısız: {msg}",
    "Self-check cancelled.": "Öz denetim iptal edildi.",
    "largest gap: {title}": "en büyük boşluk: {title}",
    # --- findings ----------------------------------------------------------
    "Findings of the last scan. Severity and confidence are separate: a high-severity finding "
    "can still be uncertain.": "Son taramanın bulguları. Önem derecesi ve güven ayrıdır: "
    "yüksek önemdeki bir bulgu yine de belirsiz olabilir.",
    "No scan yet.": "Henüz tarama yok.",
    "Select a finding to see its evidence and explanation.": (
        "Kanıtını ve açıklamasını görmek için bir bulgu seçin."
    ),
    "{shown} of {total} finding(s) shown": "{total} bulgudan {shown} tanesi gösteriliyor",
    "Minimum severity": "En düşük önem",
    "Severity": "Önem",
    "Confidence": "Güven",
    "Kind": "Tür",
    "Finding": "Bulgu",
    "Resource": "Kaynak",
    "severity": "önem",
    "confidence": "güven",
    "module": "modül",
    "Resource:": "Kaynak:",
    "Why it matters:": "Neden önemli:",
    "Recommended action:": "Önerilen işlem:",
    "First seen:": "İlk görülme:",
    "Status:": "Durum:",
    "Evidence": "Kanıt",
    "No evidence attached.": "Kanıt eklenmemiş.",
    # --- new scan ----------------------------------------------------------
    "Choose what to assess. Review the plan, then confirm you are authorized.": (
        "Neyin değerlendirileceğini seçin. Planı inceleyin, ardından yetkili olduğunuzu onaylayın."
    ),
    "Target": "Hedef",
    "Quick assessment": "Hızlı değerlendirme",
    "Full assessment": "Tam değerlendirme",
    "Custom assessment": "Özel değerlendirme",
    "Profile": "Profil",
    "Server (low-impact, read-only)": "Sunucu (düşük etki, salt okunur)",
    "Workstation": "İş istasyonu",
    "Server": "Sunucu",
    "Target profile": "Hedef profili",
    "Assisted remediation": "Destekli iyileştirme",
    "Scans are always read-only. Review and approve fixes in the Remediation Center.": (
        "Taramalar her zaman salt okunurdur. Düzeltmeleri İyileştirme Merkezi'nde inceleyip "
        "onaylayın."
    ),
    "Mode": "Mod",
    "Defender scan": "Defender taraması",
    "Optional extra folders for malware analysis, separated by ';'": (
        "Zararlı yazılım analizi için isteğe bağlı ek klasörler, ';' ile ayrılmış"
    ),
    "Malware analysis always checks Temp, Downloads, Startup and Public folders.": (
        "Zararlı yazılım analizi her zaman Temp, İndirilenler, Başlangıç ve Ortak klasörleri "
        "denetler."
    ),
    "Extra folders": "Ek klasörler",
    "Operator name": "Operatör adı",
    "I confirm I am authorized to assess this computer.": (
        "Bu bilgisayarı değerlendirme yetkim olduğunu onaylıyorum."
    ),
    "Authorize scan": "Taramayı yetkilendir",
    "Scope: {n} module(s). Mode: read-only — the host will not be modified.": (
        "Kapsam: {n} modül. Mod: salt okunur — bilgisayar değiştirilmeyecek."
    ),
    "Remediation: never during a scan; fixes are proposed afterwards in the Remediation Center "
    "and applied only with your approval.": "İyileştirme: tarama sırasında asla yapılmaz; "
    "düzeltmeler sonradan İyileştirme Merkezi'nde önerilir ve yalnızca onayınızla uygulanır.",
    "Session {id} authorized by {who}. The scan is starting; follow it on the Scan Progress "
    "page.": "Oturum {id}, {who} tarafından yetkilendirildi. Tarama başlıyor; Tarama Durumu "
    "sayfasından izleyin.",
    "{role} — detected automatically": "{role} — otomatik algılandı",
    "Not recommended on production servers during business hours.": (
        "Mesai saatlerinde üretim sunucularında önerilmez."
    ),
    "Also run a Microsoft Defender quick scan (several minutes, uses CPU).": (
        "Ayrıca Microsoft Defender hızlı taraması çalıştır (birkaç dakika, işlemci kullanır)."
    ),
    "Use": "Kullan",
    "Module": "Modül",
    "Status": "Durum",
    "Administrator": "Yönetici",
    "Impact": "Etki",
    "Access with current rights": "Mevcut haklarla erişim",
    "available": "hazır",
    "planned · Phase {n}": "planlandı · Aşama {n}",
    "not applicable": "uygulanamaz",
    "Expected performance impact: {impact}": "Beklenen performans etkisi: {impact}",
    "Administrator rights: running elevated.": "Yönetici hakları: yükseltilmiş çalışıyor.",
    "Defender quick scan: requested. It runs through Defender's own command-line tool and can "
    "be cancelled; ALBIZ never changes Defender settings.": "Defender hızlı taraması: istendi. "
    "Defender'ın kendi komut satırı aracıyla çalışır ve iptal edilebilir; ALBIZ Defender "
    "ayarlarını asla değiştirmez.",
    "Note: {n} selected module(s) are not implemented yet and will be recorded as unsupported, "
    "not as passed.": "Not: seçilen {n} modül henüz uygulanmadı; geçti olarak değil, "
    "desteklenmiyor olarak kaydedilecek.",
    "Limited: {r}": "Sınırlı: {r}",
    "Full": "Tam",
    "(server profile: one worker, low priority).": "(sunucu profili: tek iş parçacığı, düşük "
    "öncelik).",
    "Administrator rights: {n} module(s) will be limited.": (
        "Yönetici hakları: {n} modül sınırlı çalışacak."
    ),
    # --- remediation -------------------------------------------------------
    "Fixes ALBIZ can apply for findings of the last scan. Nothing changes until you review the "
    "exact changes and approve one action. A backup is taken first and every action can be "
    "rolled back.": "ALBIZ'in son taramanın bulguları için uygulayabileceği düzeltmeler. Tam "
    "değişiklikleri inceleyip bir işlemi onaylayana kadar hiçbir şey değişmez. Önce yedek "
    "alınır ve her işlem geri alınabilir.",
    "Run a scan, then select a proposed fix.": "Bir tarama çalıştırın, ardından önerilen bir "
    "düzeltmeyi seçin.",
    "Your name (recorded in the audit log)": "Adınız (denetim günlüğüne kaydedilir)",
    "I reviewed the exact changes and consequences": (
        "Tam değişiklikleri ve sonuçlarını inceledim"
    ),
    "Apply selected fix": "Seçili düzeltmeyi uygula",
    "Roll back selected action": "Seçili işlemi geri al",
    "ALBIZ is not running as administrator: fixes can be previewed but not applied or rolled "
    "back.": "ALBIZ yönetici olarak çalışmıyor: düzeltmeler önizlenebilir ama uygulanamaz veya "
    "geri alınamaz.",
    "Fix": "Düzeltme",
    "Changes": "Değişiklikler",
    "Applied actions (backups on this ALBIZ media)": "Uygulanan işlemler (yedekler bu ALBIZ "
    "ortamında)",
    "Operator": "Operatör",
    "Action id": "İşlem kimliği",
    "Rolled back": "Geri alındı",
    "already set": "zaten ayarlı",
    "No fix in the ALBIZ catalogue applies to this scan.": (
        "ALBIZ kataloğundaki hiçbir düzeltme bu taramaya uygulanmıyor."
    ),
    "Apply fix?": "Düzeltme uygulansın mı?",
    "Select an applied action and enter your name first.": (
        "Önce uygulanmış bir işlem seçin ve adınızı girin."
    ),
    "Roll back?": "Geri alınsın mı?",
    "Could not read the current settings: {e}": "Mevcut ayarlar okunamadı: {e}",
    "Apply this change now?": "Bu değişiklik şimdi uygulansın mı?",
    "Restart the computer for it to take effect.": (
        "Etkili olması için bilgisayarı yeniden başlatın."
    ),
    "yes": "evet",
    "no": "hayır",
    "Restore the previous values for:": "Şunların önceki değerleri geri yüklensin:",
    "Rolled back:": "Geri alındı:",
    # --- reports -----------------------------------------------------------
    "Reports are saved on the ALBIZ media in {dir}. Each has JSON, HTML and PDF versions and a "
    "SHA256SUMS integrity file.": "Raporlar ALBIZ ortamında {dir} klasörüne kaydedilir. Her "
    "birinin JSON, HTML ve PDF sürümü ile bir SHA256SUMS bütünlük dosyası vardır.",
    "Open HTML report": "HTML raporu aç",
    "Open folder": "Klasörü aç",
    "Verify integrity": "Bütünlüğü doğrula",
    "Compare selected": "Seçilenleri karşılaştır",
    "Select two reports (Ctrl+click) to see what changed.": (
        "Neyin değiştiğini görmek için iki rapor seçin (Ctrl+tık)."
    ),
    "Rebuild index": "Dizini yeniden oluştur",
    "Index rebuilt from {n} report folder(s).": "Dizin {n} rapor klasöründen yeniden oluşturuldu.",
    "Comparison below. 'Not re-checked' findings are not evidence of a fix.": (
        "Karşılaştırma aşağıda. 'Yeniden denetlenmedi' bulguları düzeltildiğinin kanıtı değildir."
    ),
    "Date": "Tarih",
    "Verdict": "Sonuç",
    "Risk": "Risk",
    "Coverage": "Kapsam",
    "Findings": "Bulgular",
    "Report saved: {name}": "Rapor kaydedildi: {name}",
    "Select exactly two reports to compare (Ctrl+click).": (
        "Karşılaştırmak için tam olarak iki rapor seçin (Ctrl+tık)."
    ),
    "Select a report first.": "Önce bir rapor seçin.",
    "Integrity OK: {n} file(s) match SHA256SUMS. (Hashes detect changes but are not a "
    "signature.)": "Bütünlük tamam: {n} dosya SHA256SUMS ile eşleşiyor. (Özetler değişikliği "
    "tespit eder ama imza değildir.)",
    "Report could not be saved (is the media read-only?): {e}": (
        "Rapor kaydedilemedi (ortam salt okunur mu?): {e}"
    ),
    "Cannot compare: {e}": "Karşılaştırılamıyor: {e}",
    "Integrity FAILED:": "Bütünlük BAŞARISIZ:",
    # --- risk --------------------------------------------------------------
    "Relative risk (0-100) of the last scan, how it was calculated and what could not be "
    "checked. It is not a probability of infection.": "Son taramanın göreli riski (0-100), "
    "nasıl hesaplandığı ve neyin denetlenemediği. Bir bulaşma olasılığı değildir.",
    "Relative risk": "Göreli risk",
    "Follows weighted coverage": "Ağırlıklı kapsamı izler",
    "Weighted coverage": "Ağırlıklı kapsam",
    "{n} incomplete check(s)": "{n} eksik denetim",
    "Contributing factors": "Katkıda bulunan etkenler",
    "Factor": "Etken",
    "Contribution": "Katkı",
    "Explanation": "Açıklama",
    "Coverage gaps (largest first)": "Kapsam boşlukları (en büyüğü önce)",
    "Lost": "Kayıp",
    "Reason": "Neden",
    # --- scan progress -----------------------------------------------------
    "No scan is running.": "Çalışan tarama yok.",
    "Cancel scan": "Taramayı iptal et",
    "Session {id} · authorized by {who} · read-only · {state}": (
        "Oturum {id} · yetkilendiren {who} · salt okunur · {state}"
    ),
    "Scan cancelled": "Tarama iptal edildi",
    "Scan finished": "Tarama bitti",
    "{run}. Assessment: {verdict}. {done} of {total} checks completed, {incomplete} incomplete; "
    "{n} finding(s). Weighted coverage {cov}%, relative risk {score}/100 ({conf} confidence). "
    "Incomplete checks are not treated as passed.": "{run}. Değerlendirme: {verdict}. {total} "
    "denetimden {done} tanesi tamamlandı, {incomplete} eksik; {n} bulgu. Ağırlıklı kapsam "
    "%{cov}, göreli risk {score}/100 ({conf} güven). Eksik denetimler geçti sayılmaz.",
    "Progress": "İlerleme",
    "Reason / items": "Neden / öğeler",
    "Cancelling… the current check finishes cleanly first.": (
        "İptal ediliyor… önce mevcut denetim düzgünce tamamlanıyor."
    ),
    "pending": "bekliyor",
    "Scan failed: {msg}": "Tarama başarısız: {msg}",
    "{done}/{total} items": "{done}/{total} öğe",
    "{c} check(s), {n} finding(s)": "{c} denetim, {n} bulgu",
    # --- settings ----------------------------------------------------------
    "Effective configuration. Edit config/albiz.toml on the ALBIZ media and restart; invalid "
    "values are rejected at startup.": "Geçerli yapılandırma. ALBIZ ortamındaki "
    "config/albiz.toml dosyasını düzenleyip yeniden başlatın; geçersiz değerler açılışta "
    "reddedilir.",
    "Automatic (Windows display language)": "Otomatik (Windows görüntüleme dili)",
    "Saved. Restart ALBIZ to use the new language.": (
        "Kaydedildi. Yeni dili kullanmak için ALBIZ'i yeniden başlatın."
    ),
    "Configuration file": "Yapılandırma dosyası",
    "Interface language": "Arayüz dili",
    "Report destination": "Rapor konumu",
    "Media writable": "Ortam yazılabilir",
    "Max workers": "En fazla iş parçacığı",
    "Max file size": "En büyük dosya boyutu",
    "Event log window": "Olay günlüğü aralığı",
    "{n} days": "{n} gün",
    "Online updates": "Çevrim içi güncellemeler",
    "Update endpoint": "Güncelleme adresi",
    "Log level": "Günlük düzeyi",
    "Lifecycle data reviewed": "Yaşam döngüsü verisi gözden geçirildi",
    "loaded": "yüklendi",
    "not present: safe defaults are in use": "yok: güvenli varsayılanlar kullanılıyor",
    "enabled": "etkin",
    "disabled": "devre dışı",
    "not configured": "yapılandırılmadı",
    "Could not save the language: {e}": "Dil kaydedilemedi: {e}",
    # --- updates -----------------------------------------------------------
    "Rule packages are accepted only when signed by a key built into ALBIZ. They add to the "
    "bundled rules and are verified again every time they are loaded.": "Kural paketleri "
    "yalnızca ALBIZ'e gömülü bir anahtarla imzalanmışsa kabul edilir. Paketlenmiş kurallara "
    "eklenir ve her yüklemede yeniden doğrulanır.",
    "Active rules": "Etkin kurallar",
    "Signed package": "İmzalı paket",
    "Trusted keys": "Güvenilen anahtarlar",
    "Bundled in this ALBIZ build": "Bu ALBIZ derlemesine gömülü",
    "Import package file...": "Paket dosyası içe aktar...",
    "Check online": "Çevrim içi denetle",
    "created {d}": "oluşturulma {d}",
    "Import ALBIZ rule package": "ALBIZ kural paketini içe aktar",
    "ALBIZ package (*.zip)": "ALBIZ paketi (*.zip)",
    "Installed {label}. New scans use it.": "{label} kuruldu. Yeni taramalar bunu kullanır.",
    "No update endpoint configured (updates.endpoint in albiz.toml).": (
        "Güncelleme adresi yapılandırılmadı (albiz.toml içinde updates.endpoint)."
    ),
    "Update log": "Güncelleme günlüğü",
    "{n} rule file(s)": "{n} kural dosyası",
    "expires {d}": "bitiş {d}",
    "(older than {n} days)": "({n} günden eski)",
    "Rejected": "Reddedildi",
    "None": "Yok",
    "Only bundled rules are in use.": "Yalnızca paketlenmiş kurallar kullanılıyor.",
    "Error": "Hata",
    "Could not read {name}: {e}": "{name} okunamadı: {e}",
    "Online check failed: {e}": "Çevrim içi denetim başarısız: {e}",
    "Package rejected: {e}": "Paket reddedildi: {e}",
    # --- elevation advice (application layer) ------------------------------
    "Running elevated: all planned checks can access the data they need.": (
        "Yönetici olarak çalışıyor: planlanan tüm denetimler ihtiyaç duydukları verilere "
        "erişebilir."
    ),
    "Your account is an administrator but ALBIZ is not elevated. Restart ALBIZ with 'Run as "
    "administrator' to unlock the limited checks.": "Hesabınız yönetici ama ALBIZ yükseltilmiş "
    "çalışmıyor. Sınırlı denetimlerin kilidini açmak için ALBIZ'i 'Yönetici olarak çalıştır' "
    "ile yeniden başlatın.",
    "Running as a standard user. Limited checks will be reported as partial or "
    "permission-denied; an administrator is needed for full coverage.": "Standart kullanıcı "
    "olarak çalışıyor. Sınırlı denetimler kısmi veya izin reddedildi olarak raporlanacak; tam "
    "kapsam için yönetici gerekir.",
    # --- plain-language results -------------------------------------------
    "Start a scan to see whether this computer has security problems.": (
        "Bu bilgisayarda güvenlik sorunu olup olmadığını görmek için bir tarama başlatın."
    ),
    "{n} check(s) could not be completed, so those areas remain unknown.": (
        "{n} denetim tamamlanamadı; o alanların durumu bilinmiyor."
    ),
    "{n} threat(s) found": "{n} tehdit bulundu",
    "Deal with these first. Each card below says what was found and what to do.": (
        "Önce bunlarla ilgilenin. Aşağıdaki her kart neyin bulunduğunu ve ne yapmanız "
        "gerektiğini anlatıyor."
    ),
    "{n} important security problem(s) found": "{n} önemli güvenlik sorunu bulundu",
    "No threat was detected, but these weaknesses should be fixed soon.": (
        "Tehdit tespit edilmedi, ancak bu zayıflıklar yakında giderilmeli."
    ),
    "No serious problem found": "Ciddi bir sorun bulunmadı",
    "{n} recommendation(s) can make this computer safer.": (
        "{n} öneri bu bilgisayarı daha güvenli hale getirebilir."
    ),
    "No problem found in the checked areas": "Denetlenen alanlarda sorun bulunmadı",
    "This is not a guarantee that the computer is clean.": (
        "Bu, bilgisayarın tamamen temiz olduğunun garantisi değildir."
    ),
    "Critical": "Kritik",
    "High": "Yüksek",
    "Medium": "Orta",
    "Low": "Düşük",
    "Info": "Bilgi",
    "Threat": "Tehdit",
    "Suspicious sign": "Şüpheli belirti",
    "Security setting": "Güvenlik ayarı",
    "Vulnerability": "Güvenlik açığı",
    "Information": "Bilgi",
    "Details": "Ayrıntılar",
    "What to do:": "Ne yapmalısınız:",
    "Affected: {r}": "Etkilenen: {r}",
    "Start a scan": "Tarama başlat",
    "New scan": "Yeni tarama",
    "Threats": "Tehdit",
    "Important problems": "Önemli sorun",
    "Recommendations": "Öneri",
    "Checks not completed": "Tamamlanamayan denetim",
    "What was found": "Bulunanlar",
    "What could not be checked": "Denetlenemeyenler",
    "Show technical details": "Teknik ayrıntıları göster",
    "Hide technical details": "Teknik ayrıntıları gizle",
    "No problems were found in the checks that completed.": (
        "Tamamlanan denetimlerde sorun bulunmadı."
    ),
    "Run ALBIZ as administrator to complete these checks.": (
        "Bu denetimleri tamamlamak için ALBIZ'i yönetici olarak çalıştırın."
    ),
    "ALBIZ could not look at these areas. That does not mean they are safe.": (
        "ALBIZ bu alanlara bakamadı. Bu, güvenli oldukları anlamına gelmez."
    ),
    # --- module titles -----------------------------------------------------
    "System inventory": "Sistem envanteri",
    "Defender health": "Defender sağlığı",
    "Malware analysis": "Zararlı yazılım analizi",
    "Process audit": "İşlem denetimi",
    "Startup & persistence": "Başlangıç ve kalıcılık",
    "Network audit": "Ağ denetimi",
    "Accounts & privileges": "Hesaplar ve yetkiler",
    "Security configuration": "Güvenlik yapılandırması",
    "Event log audit": "Olay günlüğü denetimi",
    "File integrity": "Dosya bütünlüğü",
    "Vulnerability assessment": "Zafiyet değerlendirmesi",
    "Server security profile": "Sunucu güvenlik profili",
    # --- reasons a module is limited without administrator rights -----------
    "Some service and software details are only visible to administrators.": (
        "Bazı hizmet ve yazılım ayrıntılarını yalnızca yöneticiler görebilir."
    ),
    "Exclusion lists and full threat history require elevation.": (
        "Dışlama listeleri ve tam tehdit geçmişi yönetici hakkı gerektirir."
    ),
    "Protected system and other users' files can only be read when elevated.": (
        "Korumalı sistem dosyaları ve diğer kullanıcıların dosyaları yalnızca yönetici olarak "
        "okunabilir."
    ),
    "Paths and signatures of system/service processes need elevation.": (
        "Sistem/hizmet işlemlerinin yolları ve imzaları yönetici hakkı gerektirir."
    ),
    "Some scheduled tasks and service configurations need elevation.": (
        "Bazı zamanlanmış görevler ve hizmet yapılandırmaları yönetici hakkı gerektirir."
    ),
    "Owning process of some connections is hidden from standard users.": (
        "Bazı bağlantıların sahibi olan işlem standart kullanıcılardan gizlidir."
    ),
    "Some account policy settings need elevation.": (
        "Bazı hesap ilkesi ayarları yönetici hakkı gerektirir."
    ),
    "Several hardening settings are readable only by administrators.": (
        "Birçok sıkılaştırma ayarını yalnızca yöneticiler okuyabilir."
    ),
    "The Security event log is restricted to administrators.": (
        "Güvenlik olay günlüğü yöneticilerle sınırlıdır."
    ),
    "Some protected system files are unreadable without elevation.": (
        "Bazı korumalı sistem dosyaları yönetici hakkı olmadan okunamaz."
    ),
    "Full update history requires elevation.": "Tam güncelleme geçmişi yönetici hakkı gerektirir.",
    "Role, feature and service configuration queries require elevation.": (
        "Rol, özellik ve hizmet yapılandırması sorguları yönetici hakkı gerektirir."
    ),
    # --- risk factor families ----------------------------------------------
    "Malicious or suspicious files": "Zararlı veya şüpheli dosyalar",
    "Defender detection engine": "Defender tespit motoru",
    "Microsoft Defender protection": "Microsoft Defender koruması",
    "Suspicious running processes": "Şüpheli çalışan işlemler",
    "Persistence / autostart": "Kalıcılık / otomatik başlatma",
    "Network exposure": "Ağ maruziyeti",
    "Accounts and privileges": "Hesaplar ve yetkiler",
    "Unpatched or unsupported software": "Yamasız veya desteklenmeyen yazılım",
    "System file integrity": "Sistem dosyası bütünlüğü",
    "Server hardening": "Sunucu sıkılaştırma",
    "Security events": "Güvenlik olayları",
    # --- verdicts ----------------------------------------------------------
    "No threat detected": "Tehdit tespit edilmedi",
    "Threat detected": "Tehdit tespit edildi",
    "Suspicious indicators": "Şüpheli göstergeler",
    "Scan incomplete": "Tarama eksik",
    "Detection engine outdated": "Tespit motoru güncel değil",
    "Scanner unavailable": "Tarayıcı kullanılamıyor",
    "Scan error": "Tarama hatası",
    # --- enum values -------------------------------------------------------
    "critical": "kritik",
    "high": "yüksek",
    "medium": "orta",
    "low": "düşük",
    "informational": "bilgi",
    "detection": "tespit",
    "suspicious_indicator": "şüpheli gösterge",
    "misconfiguration": "yanlış yapılandırma",
    "vulnerability": "zafiyet",
    "open": "açık",
    "acknowledged": "kabul edildi",
    "remediated": "iyileştirildi",
    "false_positive": "yanlış pozitif",
    "accepted_risk": "kabul edilen risk",
    "completed": "tamamlandı",
    "partial": "kısmi",
    "skipped": "atlandı",
    "permission_denied": "izin reddedildi",
    "unsupported": "desteklenmiyor",
    "error": "hata",
    "not_applicable": "uygulanamaz",
    "quick": "hızlı",
    "full": "tam",
    "custom": "özel",
    "workstation": "iş istasyonu",
    "server": "sunucu",
    "planned": "planlandı",
    "authorized": "yetkilendirildi",
    "running": "çalışıyor",
    "cancelled": "iptal edildi",
    "failed": "başarısız",
    "interrupted": "yarıda kaldı",
    "proposed": "önerildi",
    "approved": "onaylandı",
    "rejected": "reddedildi",
    "executed": "uygulandı",
    "verified": "doğrulandı",
    "rolled_back": "geri alındı",
    "none": "yok",
    "required": "gerekli",
    "ok": "tamam",
    "modified": "değiştirilmiş",
    "missing": "eksik",
    "unlisted": "listede yok",
    "invalid name": "geçersiz ad",
    "Showing the last saved scan {id}": "Son kaydedilen tarama gösteriliyor: {id}",
    "Saved result from {when}; run a new scan for the current state.": (
        "{when} tarihli kayıtlı sonuç; güncel durum için yeni tarama yapın."
    ),
}
