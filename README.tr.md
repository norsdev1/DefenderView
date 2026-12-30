# DefenderView

[English](README.md) · **Türkçe**

DefenderView, Microsoft Defender'ın yakaladıklarını veya engellediklerini, dokunmaması söylenen şeyleri ve korumanın ne zaman kapatılıp açıldığını tek listede gösterir. Sadece okur: hiçbir ayarı değiştirmez, hiçbir dosyayı geri yüklemez. FiveM ve diğer oyunlarda manuel PC kontrolü için yapıldı.

made by Nors

## Kullanım
`build\DefenderView.exe`'yi çalıştır. Windows yönetici izni ister, çünkü Defender'ın dosyaları korumalıdır. Windows 10 veya 11 (64 bit) yeterli, başka bir şey gerekmez.

## Neleri okur
| Kaynak | Ne verir |
|---|---|
| Event log | Yakalananlar ve onlara ne yapıldığı, eklenen veya silinen dışlamalar, kapatılan veya açılan koruma |
| Koruma geçmişi | Yakalananlar; hash, kullanıcı, işlem ve indirme adresiyle |
| Karantina | Karantinadaki dosyaların adı, yolu, saati ve SHA1'i. Dosyaların kendisi açılmaz |
| Registry | Şu an ayarlı dışlamalar ve izin verilen tehditler |
| MPLog | Eski tespitler, engellenen dosyalar, tehdit sayılan komut satırları, eski dışlamalar |

Aynı tespit veya dışlama tek satırdır. Detaylarda her kayıt saati ve kaynağıyla yazar.

## Bilmen gerekenler
- Defender'ın sadece baktığı dosyalar ve programlar gösterilmez. Çalışan programlar için BAM veya Prefetch aracına bak.
- Dışlama durumu: **Active** şu an ayarlı, **Removed** event loga göre silinmiş, **Not set now** sadece MPLog'da görünüyor.
- Kırmızı veya sarı satır daha yakından bakma sebebidir, **kanıt değildir**. Oyunlar ve tweak araçları da dışlama ister.

## Defender Bypass
Bu buton Defender'ın kapatıldığına ya da kayıtlarının silindiğine dair izleri arar: gerçek zamanlı koruma ve kurcalama koruması, servis, policy ayarları, dışlamalar, izin verilen tehditler, silinmiş koruma geçmişi, eksik MPLog ve temizlenmiş, silinmiş veya kapatılmış event log. FAIL açık bir işarettir, WARN "daha yakından bak" demektir.

## Kontroller
- Detaylar için satıra çift tıkla, X veya Esc kapatır. Sağ tıkla kopyala, klasörü aç veya hash'i VirusTotal'da ara.
- Kopyalanmış dosyaları okumak için MPLog, koruma geçmişi veya karantina dosyasını, `.evtx`'i ya da bir klasörü pencereye sürükle. `DefenderView.exe <yol>` da aynısını yapar. **Back to this PC** geri döner.
- Tuşlar: F5 yenile · Ctrl+F ara · Ctrl+C satırı kopyala · Enter detaylar · oklar, PgUp, PgDn, Home, End gez · Esc kapat.

Program beklenmedik şekilde kapanırsa exe'nin yanına `DefenderView-error.txt` yazar.

## Derleme
Dış kütüphane kullanmaz, sadece Windows'un kendi parçaları. MinGW-w64 ile `build.bat` (Windows) veya `./build_mingw.sh` (Linux).

- `src/core`: kayıtları okuma ve birleştirme. `tests/run_tests.sh` bunları test eder.
- `src/win`: event log, registry, dosyalar, bypass kontrolleri ve pencere.
