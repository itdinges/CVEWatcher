# CVE Monitor

Android-app die high/critical kwetsbaarheden (CVE's) en security advisories uit openbare bronnen ophaalt en filtert op de software of vendors die jij volgt.

## Functies

- **CVE's** van de laatste 7 dagen: HIGH/CRITICAL uit de [NVD](https://nvd.nist.gov/developers/vulnerabilities), aangevuld met de [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)-lijst (actief misbruikt) en de [EPSS](https://www.first.org/epss/)-kans op misbruik.
- **Advisories** via RSS/Atom. Standaard: NCSC-NL, CISA en Microsoft MSRC. Eigen feeds voeg je toe in de app.
- **Watchlist** met vendors of software (standaard: `Microsoft`). Matches worden gemarkeerd en kunnen gefilterd worden.
- **Verversen** met pull-to-refresh en automatisch elk uur op de achtergrond (WorkManager).
- **Notificaties** voor nieuwe KEV-CVE's en nieuwe items die matchen met je watchlist.
- Data staat alleen lokaal (Room/SQLite); items ouder dan 10 dagen worden opgeruimd.

## Techniek

Kotlin, Jetpack Compose, Room, WorkManager, OkHttp, kotlinx.serialization. Minimaal Android 8.0 (API 26).

## Bouwen

Lokaal met Android Studio of `gradle assembleDebug` (JDK 17, Android SDK 35). Op GitHub bouwt de workflow [Build APK](.github/workflows/build.yml) bij elke push en levert de APK als artifact.

## Release maken

1. Tag een versie en push die: `git tag v0.2.0 && git push origin v0.2.0` (of start de workflow [Release](.github/workflows/release.yml) handmatig).
2. De workflow bouwt de APK en publiceert die als GitHub Release.

Zonder signing-secrets bevat de release een debug-gesigneerde APK. Voor een eigen handtekening voeg je deze repository secrets toe: `KEYSTORE_BASE64` (base64 van je `.jks`), `KEYSTORE_PASSWORD`, `KEY_ALIAS` en `KEY_PASSWORD`. Bewaar de keystore nooit in de repository.

## Beperkingen

- Watchlist-matching is op tekst (beschrijving, CPE-vendor/product), dus false positives en misses zijn mogelijk.
- Achtergrond-refresh is best effort: Android bepaalt het precieze moment.
- Zonder NVD API-key gelden lagere rate limits; voor dit gebruik is dat voldoende.
