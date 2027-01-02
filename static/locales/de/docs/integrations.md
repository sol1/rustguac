---
source_sha256: 971f54749f0b45307a7ebd5e07282c0600072408ca1a0bb1820b4fc9103ca396
---

# Integrationen

## OIDC Single Sign-On

rustguac unterstützt OpenID Connect für die Benutzerauthentifizierung. Jeder OIDC-Provider funktioniert: Authentik, Keycloak, Okta, Azure AD, Google usw.

### Einrichtung

1. **Registrieren Sie eine Anwendung** bei Ihrem OIDC-Provider
2. Setzen Sie die Redirect-URI auf `https://your-host/auth/callback`
3. Notieren Sie Client-ID und Client-Secret
4. Fügen Sie Ihrer Konfiguration den Abschnitt `[oidc]` hinzu:

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_uri = "https://your-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

### Client-Secret

Das `client_secret` kann über die Umgebungsvariable `OIDC_CLIENT_SECRET` übergeben werden, die Vorrang vor der Konfigurationsdatei hat. Für den Produktivbetrieb wird dies empfohlen:

```bash
# Für systemd
echo 'OIDC_CLIENT_SECRET=your-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### OIDC-Gruppen

rustguac liest die Gruppenmitgliedschaften aus dem OIDC-ID-Token. Der Name des Claims ist konfigurierbar (Standard: `groups`). Gruppen werden verwendet für:

- **Automatische Rollenzuweisung** über Gruppen-zu-Rollen-Zuordnungen (siehe [Rollen und Zugriffssteuerung](roles-and-access-control.md))
- **Zugriff auf Ordner der Verbindungen**: Ordner können auf bestimmte OIDC-Gruppen beschränkt werden

Wenn Ihr Provider zusätzliche Scopes benötigt, damit die Gruppen im Token enthalten sind, fügen Sie diese zu `extra_scopes` hinzu:

```toml
extra_scopes = ["groups"]
```

### Anmeldeablauf

1. Der Benutzer klickt in der Weboberfläche auf „Mit SSO anmelden“ oder wird automatisch weitergeleitet,
   wenn `[oidc] auto_login = true` gesetzt ist
2. Weiterleitung zum OIDC-Provider mit PKCE-Challenge
3. Nach der Authentifizierung leitet der Provider zu `/auth/callback` weiter
4. rustguac validiert das Token (PKCE + Nonce) und liest Benutzerinformationen und Gruppen aus
5. Der Benutzer wird in der Datenbank angelegt oder aktualisiert
6. Die Gruppen-zu-Rollen-Zuordnungen werden ausgewertet (die höchste passende Rolle gewinnt)
7. Ein Sitzungscookie wird gesetzt und der Benutzer zur Anwendung weitergeleitet

Setzen Sie `auto_login = true` unter `[oidc]`, um diesen Ablauf zu starten, sobald ein
nicht authentifizierter Besucher die Anmeldeseite öffnet. Die Weiterleitung wartet, bis der
Provider erreichbar ist, behält die manuelle SSO-Schaltfläche als Ausweichmöglichkeit bei und
versucht es nach einem Fehler beim Callback nicht automatisch erneut. Um das automatische SSO zu umgehen
und einen API-Schlüssel zu verwenden, öffnen Sie `/login` und klappen **Mit API-Schlüssel anmelden** auf.

### Abmeldung

`GET /auth/logout` löscht das Sitzungscookie, entfernt die Authentifizierungssitzung aus der Datenbank und leitet zu `/login` weiter. Diese Seite startet keine automatische OIDC-Anmeldung, sodass Benutzer nach dem Abmelden die Authentifizierung per API-Schlüssel wählen können.

### Anleitung für Authentik

[Authentik](https://goauthentik.io/) ist ein empfehlenswerter Open-Source-Identity-Provider, der gut mit rustguac zusammenarbeitet.

**1. Legen Sie in Authentik ein Scope-Mapping `groups` an** (überspringen, falls Ihre Instanz bereits eines hat):

Authentik liefert standardmäßig kein Scope-Mapping `groups` mit, daher kann der Scope `groups` am Provider erst ausgewählt werden, wenn eines existiert.

- Gehen Sie zu **Customisation > Property Mappings > Create**
- Typ: **Scope Mapping** (unter OAuth2/OpenID)
- Name: `rustguac groups`
- Scope-Name: `groups`
- Beschreibung (optional): `Group memberships for rustguac`
- Ausdruck:

  ```python
  return {
      "groups": [group.name for group in request.user.ak_groups.all()],
  }
  ```

Dadurch entsteht im ID-Token ein Claim `groups` mit den Namen der Authentik-Gruppen des Benutzers. rustguac verwendet ihn für die Gruppen-zu-Rollen-Zuordnung (Schritt 7).

**2. Legen Sie ein Scope-Mapping `email` an, das die E-Mail-Adresse als verifiziert markiert:**

Das Standard-Mapping `email` von Authentik sendet für jeden Benutzer `"email_verified": False`, und rustguac lehnt eine Anmeldung ab, deren E-Mail-Adresse laut Provider nicht verifiziert ist (siehe [Wie eine Anmeldung einem Benutzer zugeordnet wird](roles-and-access-control.md#how-a-login-is-matched-to-a-user)). Ohne diesen Schritt schlägt jede Anmeldung mit „Your identity provider says your email address is not verified“ fehl.

- Gehen Sie zu **Customisation > Property Mappings > Create**
- Typ: **Scope Mapping** (unter OAuth2/OpenID)
- Name: `rustguac email (verified)`
- Scope-Name: `email`
- Ausdruck:

  ```python
  return {
      "email": request.user.email,
      "email_verified": True,
  }
  ```

Damit teilen Sie rustguac mit, dass der Adresse vertraut werden kann. Verwenden Sie dies also nur, wenn Ihre Benutzer ihre eigene E-Mail-Adresse in Authentik nicht ändern können. Prüfen Sie, dass **System > Settings > Allow users to change email** deaktiviert ist oder dass die E-Mail-Adresse jedes Kontos von einem Administrator oder einer vertrauenswürdigen Quelle wie Ihrem Verzeichnisdienst gesetzt wird.

Wenn Sie das Mapping nicht ändern können, akzeptiert `allow_unverified_email = true` unter `[oidc]` in der Konfiguration von rustguac die Anmeldungen stattdessen, mit derselben Einschränkung.

**3. Legen Sie in Authentik einen Provider an:**

- Gehen Sie zu **Applications > Providers > Create**
- Wählen Sie **OAuth2/OpenID Connect**
- Name: `rustguac`
- Authorization flow: Wählen Sie Ihren Standard-Autorisierungsablauf (z. B. `default-provider-authorization-implicit-consent`)
- Client type: **Confidential**
- Redirect URIs: `https://your-rustguac-host/auth/callback`
- Unter **Advanced protocol settings**:
  - Scopes: Wählen Sie `openid` und `profile`, **das Mapping `rustguac email (verified)` aus Schritt 2 anstelle des Standard-Mappings `email`** und das Mapping `rustguac groups` aus Schritt 1

**4. Legen Sie eine Anwendung an:**

- Gehen Sie zu **Applications > Applications > Create**
- Name: `rustguac`
- Slug: `rustguac`
- Provider: Wählen Sie den soeben angelegten Provider
- Launch URL: `https://your-rustguac-host/`

**5. Notieren Sie die Provider-Daten:**

- Kehren Sie zum Provider zurück und notieren Sie **Client ID** und **Client Secret**
- Der **OpenID Configuration Issuer** lautet: `https://authentik.example.com/application/o/rustguac/`

**6. Konfigurieren Sie rustguac:**

```toml
[oidc]
issuer_url = "https://authentik.example.com/application/o/rustguac/"
client_id = "your-client-id"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
extra_scopes = ["groups"]
```

```bash
echo 'OIDC_CLIENT_SECRET=your-client-secret' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

**7. (Optional) Richten Sie Gruppen-zu-Rollen-Zuordnungen ein:**

Legen Sie in Authentik Gruppen an (z. B. `rustguac-admins`, `rustguac-operators`) und weisen Sie ihnen Benutzer zu. Konfigurieren Sie dann auf der Admin-Seite von rustguac Gruppen-zu-Rollen-Zuordnungen, sodass die Gruppenmitgliedschaft bei der Anmeldung automatisch Rollen zuweist. Einzelheiten finden Sie unter [Rollen und Zugriffssteuerung](roles-and-access-control.md).

### Anleitung für Microsoft Entra ID (Azure AD)

Entra ID funktioniert mit rustguac über OIDC, stellt Gruppenmitgliedschaften
aber anders bereit als Authentik / Keycloak / JumpCloud, was häufig
zu Fehlern führt.

**Wesentlicher Unterschied:** Entra ID hat **keinen** OAuth-Scope `groups`.
Gruppen kommen als **Claim** im ID-Token zurück, der pro App-Registrierung
konfiguriert wird. Wenn Sie `extra_scopes = ["groups"]` aus der Authentik-Konfiguration
oben in eine Entra-Einrichtung übernehmen, schlägt die Anmeldung fehl mit:

```
AADSTS650053: The application asked for scope 'groups' that doesn't exist on the resource '00000003-0000-0000-c000-000000000000'
```

**1. Registrieren Sie die Anwendung** im Entra-Portal:

- Gehen Sie zu **Microsoft Entra ID > App registrations > New registration**
- Name: `rustguac` (oder ein Name Ihrer Wahl)
- Supported account types: **Single tenant** (oder was zu Ihrer
  Umgebung passt)
- Redirect URI: Typ **Web**, Wert `https://your-rustguac-host/auth/callback`
- Notieren Sie **Application (client) ID** und **Directory (tenant) ID**

**2. Erstellen Sie ein Client-Secret:**

- Gehen Sie in Ihrer neuen App-Registrierung zu **Certificates & secrets > Client
  secrets > New client secret**
- Notieren Sie den **Value** (er wird nur einmal angezeigt)

**3. Fügen Sie dem ID-Token einen Gruppen-Claim hinzu:**

Dieser Schritt ersetzt den Scope `groups` von Authentik.

- Gehen Sie in Ihrer App-Registrierung zu **Token configuration > Add groups claim**
- Aktivieren Sie **ID token**
- Wählen Sie die auszugebenden Gruppen:
  - **Security groups** nur für Sicherheitsgruppen (am häufigsten)
  - **All groups (includes distribution lists and directory roles)**, wenn
    Sie auch Verteilerlisten benötigen
- Im Unterabschnitt **Group ID**: Behalten Sie die Standardeinstellung bei, um die
  **Objekt-IDs** der Gruppen auszugeben (empfohlen; bleiben bei Umbenennung stabil), oder klappen Sie die
  optionalen Einstellungen auf und wählen Sie **sAMAccountName**, wenn Sie Gruppennamen
  bevorzugen. Wenn Sie Namen wählen, müssen die Gruppen-zu-Rollen-Zuordnungen, die Sie auf
  der Admin-Seite von rustguac konfigurieren, auf diese Namen verweisen.
- Speichern

**4. Konfigurieren Sie rustguac:**

```toml
[oidc]
issuer_url = "https://login.microsoftonline.com/{tenant-id}/v2.0"
client_id = "{application-client-id}"
redirect_uri = "https://your-rustguac-host/auth/callback"
default_role = "operator"
groups_claim = "groups"
# Setzen Sie für Entra NICHT extra_scopes = ["groups"]. Die Gruppen stammen aus dem
# in Schritt 3 konfigurierten Claim, nicht aus einer Scope-Anfrage. Lassen Sie extra_scopes
# ungesetzt (oder [] leer), sofern Sie keine anderen Entra-Scopes benötigen.
```

```bash
echo 'OIDC_CLIENT_SECRET={your-client-secret}' >> /opt/rustguac/env
chmod 600 /opt/rustguac/env
sudo systemctl restart rustguac
```

Ersetzen Sie `{tenant-id}` durch Ihre Directory (tenant) ID aus Schritt 1. Die
Issuer-URL `{tenant-id}/v2.0` ist erforderlich (der v1-Endpunkt liefert nicht
die Claims, die rustguac erwartet).

**5. (Optional) Gruppen-zu-Rollen-Zuordnungen:**

Nach Ihrer ersten erfolgreichen Anmeldung erscheinen Ihre Gruppen in der
Liste der **gesehenen Gruppen** auf der Admin-Seite von rustguac. Dort können Sie
Objekt-IDs von Gruppen (oder Namen, falls Sie in Schritt 3 sAMAccountName gewählt haben)
rustguac-Rollen zuordnen. Siehe [Rollen und Zugriffssteuerung](roles-and-access-control.md).

### Fehlerbehebung

- **`AADSTS650053: scope 'groups' doesn't exist`**: In Ihrer Konfiguration steht
  `extra_scopes = ["groups"]`. Entfernen Sie es. Die Gruppen von Entra
  kommen über den in Schritt 3 oben konfigurierten Claim, nicht über einen Scope.
- **Nach der Anmeldung keine Gruppen im Token**: Prüfen Sie, ob Schritt 3 in
  der richtigen App-Registrierung gespeichert wurde und ob Sie die
  Issuer-URL `v2.0` verwenden.
- **Gruppen erscheinen als Objekt-IDs statt als Namen**: Das ist die Standardeinstellung. Verwenden Sie entweder
  die Objekt-IDs in Ihren Gruppen-zu-Rollen-Zuordnungen (stabil, empfohlen)
  oder stellen Sie den Claim in Schritt 3 auf `sAMAccountName` um und verwenden Sie Namen.
- **`ID token verification failed` mit `Signature verification failed`
  im Log**: Die Logzeile gibt an, ob die Schlüssel-ID des Tokens
  (`token_kid`) unter den veröffentlichten Schlüsseln des Providers ist. Ist sie das nicht,
  liegt es meist daran, dass die App unter **Enterprise applications**
  statt unter **App registrations** angelegt wurde: Entra signiert die Tokens dann mit einem
  app-spezifischen Schlüssel, den der Standard-Schlüsselsatz nicht enthält. Legen Sie
  die App wie in Schritt 1 an. Ein Neustart schließt außerdem eine Schlüsselrotation seit dem
  Start von rustguac aus.
- **Die Anmeldung gelingt, aber `default_role` wird nicht angewendet**: Standardmäßig
  gilt sie nur beim Anlegen eines Kontos; bestehende Benutzer behalten ihre gespeicherte Rolle,
  sofern keine Gruppenzuordnung passt. Setzen Sie `sync_role_on_login = true`, um auch
  bestehende Benutzer abzugleichen. Siehe [SSO-verwaltete Rollen](roles-and-access-control.md#sso-managed-roles).

### Ausgehender HTTP-Proxy (Egress)

Wenn rustguac Ihren Identity-Provider über einen ausgehenden HTTP-Proxy (zum Beispiel Squid) erreichen muss, ist weder eine Codeänderung noch eine Konfigurationsoption nötig. Der OIDC-Client berücksichtigt die üblichen Proxy-Umgebungsvariablen. Setzen Sie diese also in der Umgebung des Dienstes und starten Sie ihn neu.

```bash
# Für systemd (dieselbe env-Datei wie für das Client-Secret oben)
cat >> /opt/rustguac/env <<'EOF'
HTTPS_PROXY=http://squid.example.internal:3128
HTTP_PROXY=http://squid.example.internal:3128
NO_PROXY=127.0.0.1,localhost,.internal
EOF
systemctl restart rustguac
```

Das Schema der Proxy-URL ist `http://` (das ist Ihre Verbindung zu Squid), auch wenn der OIDC-Issuer `https` verwendet. rustguac erreicht einen `https`-Issuer über den Proxy mit einem HTTP-`CONNECT`-Tunnel, den Squid standardmäßig erlaubt. Die Variablen werden einmalig gelesen, wenn rustguac beim Start seinen HTTP-Client erstellt; nach einer Änderung ist daher ein Neustart erforderlich.

Zwei Punkte sind zu beachten:

- **Der Egress zu Vault/OpenBao verwendet dieselben Variablen.** Der Vault-Client von rustguac teilt sich die Proxy-Konfiguration, sodass ein dienstweites `HTTPS_PROXY` auch den Vault-Verkehr über Squid leitet. Wenn Ihr Vault intern ist, fügen Sie seinen Host zu `NO_PROXY` hinzu (wie `.internal` oben). Verbindungen zu guacd sind lokales TCP und laufen nie über den Proxy.
- **TLS-Interception (SSL Bump).** Wenn Squid TLS neu signiert, muss rustguac der CA von Squid vertrauen. Fügen Sie sie entweder dem Vertrauensspeicher des Systems hinzu (`update-ca-certificates`) oder verweisen Sie rustguac direkt darauf:

  ```toml
  [oidc]
  ca_cert = "/etc/rustguac/squid-ca.pem"
  ```

  Verwenden Sie nicht `tls_skip_verify = true`, um einen Bump zu umgehen: Das deaktiviert die Zertifikatsprüfung vollständig und setzt Ihr `client_secret` und Ihre Tokens Man-in-the-Middle-Angriffen aus. Ist Squid ein reiner `CONNECT`-Tunnel ohne Bump, wird das Zertifikat des Providers durchgehend durchgereicht und es ist nichts weiter nötig.

---

## Vault/OpenBao-Verbindungen

Die Verbindungsfunktion speichert Verbindungseinträge in [HashiCorp Vault](https://www.vaultproject.io/) oder [OpenBao](https://openbao.org/) KV v2. Anmeldedaten werden serverseitig gelesen und nie an den Browser gesendet. **Für die Verbindungsfunktion (Einträge, Ordner, die Seite Verbindungen) ist entweder Vault oder OpenBao erforderlich**; ohne eines davon bietet rustguac nur Ad-hoc-Verbindungen über **Mit Host verbinden** (neben dem Suchfeld auf jeder Seite).

### Schnellstart-Skript

Für eine neue Installation auf einem einzelnen Host automatisiert `contrib/vault-quickstart.sh` die unten beschriebenen manuellen Schritte. Es erkennt die CLI `vault` oder `bao` automatisch und unterstützt drei Modi:

| Modus | Was er tut | Verwendung |
|------|-------------|------------|
| (Standard) | Richtet ein bestehendes Vault mit `$VAULT_ADDR` und `$VAULT_TOKEN` ein | Bereits betriebenes Vault |
| `--dev`   | Startet einen In-Memory-Server im Dev-Modus und richtet ihn ein | Demos, Wegwerf-Entwicklungsumgebungen |
| `--local` | Installiert Vault oder OpenBao als systemd-Dienst mit Dateispeicher und Auto-Unseal von der Festplatte | rustguac-Installationen auf einem einzelnen Host |

```bash
# Ein bestehendes Vault einrichten:
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.xxxxxxxx
./contrib/vault-quickstart.sh

# Vault lokal mit Auto-Unseal installieren (nach `apt install vault`):
sudo ./contrib/vault-quickstart.sh --local

# Dasselbe mit OpenBao:
sudo ./contrib/vault-quickstart.sh --cli bao --local
```

Das Skript installiert das Vault- oder OpenBao-Binary **nicht** selbst: Installieren Sie zuerst eines aus Ihrer Distribution oder aus den Upstream-Paketen. Nach dem Lauf gibt das Skript den Block `[vault]` für `config.toml` und die Zeile `VAULT_SECRET_ID` für die env-Datei von systemd aus.

> **Sicherheitshinweis zu `--local`:** Der Unseal-Schlüssel wird auf der Festplatte unter `/etc/vault.d/unseal-key` (oder `/etc/openbao/unseal-key`) mit Modus 0400 root:root gespeichert, und daneben wird eine Datei `SECURITY.txt` abgelegt. Wer root-Rechte oder Lesezugriff auf diese Datei hat, besitzt den Secret-Store. Dieser Kompromiss ist für rustguac-Hosts mit nur einem Server in Ordnung (wo eine Kompromittierung von root ohnehin die vollständige Kompromittierung bedeutet), für Umgebungen mit höherem Schutzbedarf aber inakzeptabel. Verwenden Sie für echten Produktivbetrieb Auto-Unseal über ein Cloud-KMS: [Vault](https://developer.hashicorp.com/vault/docs/configuration/seal) | [OpenBao](https://openbao.org/docs/configuration/seal/).

### Vault einrichten

Die folgenden manuellen Schritte entsprechen dem, was `vault-quickstart.sh` automatisiert. Verwenden Sie sie, wenn Sie die einzelnen Bestandteile verstehen möchten oder von den Standardwerten abweichen müssen (Mount-Pfad, Policy-Name, AppRole-TTLs).

**1. Aktivieren Sie KV v2** (überspringen, falls bereits aktiviert):

```bash
vault secrets enable -path=secret kv-v2
```

**2. Erstellen Sie eine Policy** für rustguac:

```bash
vault policy write rustguac - <<'EOF'
# Connections entries: create, read, update, soft-delete
path "secret/data/rustguac/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# Folder/entry listing and permanent deletion
# - "list" + "read": browse the connections
# - "delete": permanently remove entries and folders
#   (KV v2 permanent deletes go through the metadata/ path, not data/)
path "secret/metadata/rustguac/*" {
  capabilities = ["list", "read", "delete"]
}
EOF
```

> **Hinweis:** Beide Policy-Pfade sind erforderlich. Ein häufiger Fehler ist, `delete` beim Metadata-Pfad wegzulassen: Das führt beim Löschen von Einträgen oder Ordnern zu Fehlern „vault access denied“. Einzelheiten zur Aufteilung in die Pfade `data/` und `metadata/` finden Sie in der [Vault-KV-v2-API-Dokumentation](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2).

**3. Aktivieren Sie die AppRole-Authentifizierung** und legen Sie eine Rolle an:

```bash
vault auth enable approle

vault write auth/approle/role/rustguac \
    token_policies="rustguac" \
    token_ttl=1h \
    token_max_ttl=4h \
    secret_id_ttl=0

# role_id abrufen (in config.toml eintragen)
vault read auth/approle/role/rustguac/role-id

# secret_id erzeugen (als Umgebungsvariable VAULT_SECRET_ID setzen)
vault write -f auth/approle/role/rustguac/secret-id
```

**4. Konfigurieren Sie rustguac:**

```toml
[vault]
addr = "https://vault.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# mount = "secret"          # KV-v2-Mount (Standard)
# base_path = "rustguac"    # Basispfad (Standard)
# namespace = "my-ns"       # Vault Enterprise / OpenBao
# instance_name = "prod-1"  # instanzbezogene Einträge
```

Setzen Sie die Secret-ID:

```bash
echo 'VAULT_SECRET_ID=<secret_id>' > /opt/rustguac/env
chmod 600 /opt/rustguac/env
```

### mTLS (Authentifizierung mit Client-Zertifikat)

Wenn Ihr Vault- oder OpenBao-Server Mutual TLS (Client-Zertifikate) verlangt, fügen Sie die Zertifikatspfade dem Abschnitt `[vault]` hinzu:

```toml
[vault]
addr = "https://openbao.example.com:8200"
role_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ca_cert = "/opt/rustguac/certs/vault-ca.pem"
client_cert = "/opt/rustguac/certs/vault-client.pem"
client_key = "/opt/rustguac/certs/vault-client-key.pem"
```

| Feld | Beschreibung |
|-------|-------------|
| `ca_cert` | Eigenes CA-Zertifikat (PEM) zur Prüfung des Vault-Servers. Verwenden Sie es, wenn Vault eine private oder selbstsignierte CA nutzt. |
| `client_cert` | Client-Zertifikat (PEM), das Vault für mTLS vorgelegt wird. |
| `client_key` | Privater Schlüssel des Clients (PEM). Erforderlich, wenn `client_cert` gesetzt ist. |

Stellen Sie sicher, dass die Zertifikatsdateien für den Systembenutzer `rustguac` lesbar sind und restriktive Berechtigungen haben:

```bash
mkdir -p /opt/rustguac/certs
cp ca.pem client.pem client-key.pem /opt/rustguac/certs/
chown rustguac:rustguac /opt/rustguac/certs/*
chmod 600 /opt/rustguac/certs/client-key.pem
chmod 644 /opt/rustguac/certs/ca.pem /opt/rustguac/certs/client.pem
```

### Pfadstruktur in KV v2

| Pfad | Beschreibung |
|------|-------------|
| `rustguac/shared/<folder>/.config` | Ordner-Metadaten: `{"allowed_groups":[...], "description":"..."}` |
| `rustguac/shared/<folder>/<entry>` | Verbindungseintrag (von allen Instanzen gemeinsam genutzt) |
| `rustguac/instance/<name>/<folder>/<entry>` | Instanzspezifischer Eintrag (erfordert `instance_name`) |

### Authentifizierung mit Workload-JWT

Vault und OpenBao können Workload-JWTs prüfen, einschließlich projizierter
Service-Account-Tokens von Kubernetes. Damit authentifiziert sich der rustguac-Server beim
Secret-Store; die OIDC-Authentifizierung der Browser-Benutzer ersetzt es nicht.

Konfigurieren Sie einen JWT-Auth-Mount mit dem Issuer des Workloads und eine Rolle, die an
genau den Service-Account und eine eigene Audience gebunden ist. Zum Beispiel mit der bestehenden
KV-Policy `rustguac`:

```sh
vault auth enable -path=workload-jwt jwt
vault write auth/workload-jwt/config \
  oidc_discovery_url="https://issuer.example.com" \
  bound_issuer="https://issuer.example.com"
vault write auth/workload-jwt/role/rustguac \
  role_type=jwt user_claim=sub \
  bound_subject="system:serviceaccount:remote-access:rustguac" \
  bound_audiences=vault token_policies=rustguac \
  token_ttl=5m token_max_ttl=5m token_explicit_max_ttl=5m
```

Verwenden Sie die tatsächliche Issuer-URL Ihres Clusters. Deren OIDC-Discovery- und Signaturschlüssel-Endpunkte
müssen vom Secret-Store aus erreichbar sein. Dafür sind keine TokenReview-Zugangsdaten
erforderlich. Die JWT-Prüfung berücksichtigt allerdings keine Widerrufe in Kubernetes:
JWTs gelöschter Pods oder Service-Accounts bleiben bis zum Ablauf des Tokens gültig, und
bereits ausgestellte Vault/OpenBao-Sitzungen haben ihre eigene Lebensdauer. Halten Sie beide kurz.

Binden Sie ein projiziertes Token in den rustguac-Container ein (relevanter Ausschnitt der Pod-Spezifikation):

```yaml
spec:
  serviceAccountName: rustguac
  automountServiceAccountToken: false
  containers:
    - name: rustguac
      # Image und weitere Einstellungen ausgelassen
      volumeMounts:
        - name: vault-identity
          mountPath: /var/run/secrets/vault
          readOnly: true
  volumes:
    - name: vault-identity
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 600
```

Konfigurieren Sie rustguac ohne `role_id` oder `VAULT_SECRET_ID`:

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"

[vault.jwt_auth]
mount = "workload-jwt"
role = "rustguac"
path = "/var/run/secrets/vault/token"
```

Im JWT-Modus wird die Datei bei der Anmeldung und bei erneuter Authentifizierung neu gelesen, auch nach einem 403.
Ein fehlendes, leeres oder abgelehntes JWT löst keinen Rückfall auf AppRole aus. Verwenden Sie denselben
verschachtelten Block unter `vault_shared` oder `vault_local` für weitere Backends.

#### Andere Identitätsquellen

Derselbe Block `[vault.jwt_auth]` funktioniert mit jedem Issuer, den Vault oder OpenBao prüfen kann.
Richten Sie den Auth-Mount auf die Discovery-URL oder die Schlüssel dieses Issuers aus, binden Sie die Rolle an die
Identität des Workloads und übergeben Sie rustguac das Token über `path` oder `token_command`.

**Nomad.** Betreiben Sie rustguac als Nomad-Job mit einer Workload-Identität, die in eine Datei geschrieben wird,
und vertrauen Sie am Auth-Mount dem JWKS von Nomad (`https://<nomad>/.well-known/jwks.json`).
Nomad erneuert das Token nach ungefähr der Hälfte seiner TTL.

```hcl
identity {
  name     = "vault_default"
  aud      = ["vault"]
  ttl      = "1h"
  file     = true
  filepath = "secrets/vault.jwt"
}
```

`filepath` ist relativ zum Arbeitsverzeichnis des Tasks; geben Sie rustguac den Pfad so an,
wie der Task ihn sieht (bei den Treibern `docker` und `exec` ist das Secrets-Verzeichnis
`/secrets`):

```toml
[vault.jwt_auth]
mount = "nomad-jwt"
role = "rustguac"
path = "/secrets/vault.jwt"
```

**SPIRE.** Auf einem Rechner mit SPIRE-Agent hält `spiffe-helper` ein JWT-SVID
für eine Audience in einer Datei bereit und erneuert es vor dem Ablauf. Vertrauen Sie am Auth-Mount dem
OIDC-Discovery-Provider des SPIRE-Servers und binden Sie die Rolle an die
SPIFFE-ID von rustguac.

```
# spiffe-helper helper.conf
agent_address = "/run/spire/agent/public/api.sock"
daemon_mode = true
jwt_svids = [{ jwt_audience = "vault", jwt_svid_file_name = "/run/rustguac/vault.jwt" }]
jwt_svid_file_mode = 0600
```

```toml
[vault.jwt_auth]
mount = "spire-jwt"
role = "rustguac"
path = "/run/rustguac/vault.jwt"
```

SPIRE kann einen Rechner ohne gespeichertes Secret identifizieren, zum Beispiel mit einem TPM
(Node-Attestierung `tpm_devid`), was auch Proxmox-VMs mit virtuellem TPM einschließt.
Wir arbeiten an einer dokumentierten Einrichtung mit Proxmox-vTPM.

**Cloud-VMs.** Wo die Plattform einer VM auf Anfrage ein signiertes Identitätstoken ausstellt
(Azure Managed Identity, der Metadatenserver von GCP), kann ein kleines Skript es abrufen.
Es muss das Token ausgeben und sonst nichts:

```toml
[vault.jwt_auth]
mount = "azure-jwt"
role = "rustguac"
token_command = ["/opt/rustguac/bin/fetch-vault-jwt"]
```

**Was die JWT-Anmeldung beseitigt und was nicht.** Sie beseitigt die langlebige AppRole-Secret-ID
vom rustguac-Host nur dann, wenn die Plattform selbst für den
Workload bürgt (Kubernetes, Nomad, SPIRE-Attestierung, ein Cloud-Anbieter). Ein JWT
mit einem Client-Secret bei einem Identity-Provider abzurufen, verlagert das Secret nur an eine andere Stelle.

### Extern verwaltete Tokens (Vault/OpenBao Agent)

Verwenden Sie `token_file`, wenn sich bereits ein anderer Prozess bei Vault oder OpenBao authentifiziert
und eine Token-Datei pflegt. So bleiben Authentifizierungs-Plugins und Bootstrap-Zugangsdaten
außerhalb von rustguac. Die Datei enthält ein **bereits ausgestelltes Vault/OpenBao-Token**,
kein JWT, das über `jwt_auth` eingetauscht wird.

```toml
[vault]
addr = "https://vault.example.com:8200"
mount = "secret"
base_path = "rustguac"
ca_cert = "/run/pki/ca.pem"
token_file = "/run/vault-agent/token"
```

Lassen Sie `role_id` und `jwt_auth` weg; eine Kombination einer dieser Optionen mit `token_file` wird abgelehnt.
Beim Verbindungsaufbau validiert rustguac das aktuelle Token mit `GET /v1/auth/token/lookup-self`.
Die Token-Policy muss diesen Aufruf erlauben (normalerweise in der Default-Policy enthalten).
Ein ungültiges Token lässt das Backend getrennt, während die bestehende Wiederverbindungsschleife
es erneut versucht, sodass ein Ersatztoken des Agents den Zugriff wiederherstellen kann. Unter Unix
warnt rustguac beim Start außerdem, wenn die Sink-Datei für die Gruppe oder alle lesbar ist.
Es wird keine `VAULT_SECRET_ID` benötigt. Dieselbe Option funktioniert unabhängig in
`[vault_shared]` und `[vault_local]`, zum Beispiel wenn jedes Backend seinen eigenen
Agent, sein eigenes Token und eine Policy mit minimalen Rechten hat:

```toml
[vault_shared]
addr = "https://shared-vault.example.com:8200"
token_file = "/run/shared-agent/token"

[vault_local]
addr = "https://local-vault.example.com:8200"
token_file = "/run/local-agent/token"
```

**Beispiel: eine VM mit zertifikatsbasiertem Auto-Auth.** Betreiben Sie Vault Agent oder OpenBao
Agent als überwachten Dienst auf dem Host. Richten Sie die Zertifikats-Auth-Rolle des Servers
und eine passende KV-Policy separat ein. Eine minimale Agent-Konfiguration ist:

```hcl
vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/run/pki/ca.pem"
}

auto_auth {
  method "cert" {
    mount_path = "auth/cert"
    config = {
      name        = "rustguac"
      ca_cert     = "/run/pki/ca.pem"
      client_cert = "/run/agent-pki/client.pem"
      client_key  = "/run/agent-pki/client-key.pem"
      reload      = true
    }
  }
  sink "file" {
    config = {
      path = "/run/vault-agent/token"
      mode = 0600
    }
  }
}
```

Der Agent übernimmt Anmeldung, Erneuerung und erneute Authentifizierung; rustguac braucht den Sink, nicht
den privaten Schlüssel des Agents. `reload` liest das Zertifikatspaar bei Authentifizierungsversuchen
neu ein; Ausstellung und Erneuerung der Zertifikate bleiben eine externe Aufgabe. Versionsspezifische
Optionen finden Sie in der Dokumentation zum Zertifikats-Auto-Auth von
[Vault](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/methods/cert)
und [OpenBao](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/).
Andere Auto-Auth-Methoden des Agents funktionieren genauso gut: rustguac nutzt nur deren Datei-Sink.

**Beispiel: Docker Compose oder eine andere Container-Runtime.** Betreiben Sie einen Agent neben
rustguac und teilen Sie ein geschütztes Token-Verzeichnis: mit Schreibzugriff für den Agent,
schreibgeschützt für rustguac. Binden Sie das **Verzeichnis** ein, nicht eine einzelne Token-Datei,
damit ein atomares Ersetzen sichtbar bleibt. Stimmen Sie UIDs/GIDs und Dateiberechtigungen so ab, dass
rustguac den Sink lesen kann, ohne dass er für alle lesbar ist. Bewahren Sie die
Bootstrap-Zugangsdaten des Agents in einem separaten Mount auf, auf den rustguac keinen Zugriff hat. Die TOML-Konfiguration
oben bleibt unverändert; in rustguac ist kein Agent-Prozess enthalten.

**Beispiel: ein bestehender Credential-Manager.** Jeder vertrauenswürdige Prozess kann dieselbe
Klartext-Token-Datei pflegen. Schreiben Sie eine Temporärdatei mit eingeschränkten Rechten im selben
Verzeichnis und benennen Sie sie dann über den Sink um, um unvollständige Lesevorgänge zu vermeiden. Liefern Sie ein
ausgepacktes Token, keinen Response-Wrapping-Umschlag und kein JSON-Objekt.

Laufzeitverhalten und Sicherheitsgrenzen:

- Die Datei wird bei jeder Vault-Anfrage neu geöffnet, sodass ein Austausch keinen Neustart erfordert.
  Umgebende Leerzeichen werden entfernt; leere, fehlerhafte, nicht lesbare oder zu große
  Dateien (mehr als 64 KiB) führen zur Ablehnung, ohne Rückfall auf eine andere Identität.
- Bei einem 403 liest rustguac die Datei neu und versucht es nur dann einmal erneut, wenn sich das Token geändert hat.
  Unveränderte abgelehnte Tokens werden nicht erneut versucht. Der Dateiinhalt wird nie protokolliert.
- rustguac erneuert oder widerruft extern verwaltete Tokens nicht und ruft auch keinen Login-Endpunkt
  auf. Der Manager muss sie gültig halten und bei Bedarf ersetzen.
  Eine lesbare Datei allein beweist keine Gültigkeit: Der Server setzt Ablauf und
  Policy durch. Stoppt der Agent, kann ein vorhandenes gültiges Token bis zu seinem Ablauf weiter funktionieren.
- Verwenden Sie ein Anwendungstoken mit minimalen Rechten, nie ein Root-Token. Das Token ist ein
  Bearer-Credential, auf das rustguac zugreifen kann; ein schreibgeschützter Mount verhindert Schreibzugriffe,
  nicht den Diebstahl durch einen kompromittierten Prozess. Bevorzugen Sie speicherbasierten Storage und bedenken Sie
  eine mögliche Offenlegung über Swap oder Core-Dumps. Schützen Sie das übergeordnete Verzeichnis vor nicht vertrauenswürdigen Schreibzugriffen.
- Dies ändert nur die Backend-Authentifizierung, nicht das SSO der Benutzer, die Ordnerautorisierung,
  die KV-Pfade oder die Anmeldedaten der Ziele. Bestehende TLS- und Namespace-Optionen gelten weiterhin.

### Token-Verwaltung

Bei AppRole- und Workload-JWT-Authentifizierung verwaltet rustguac die Vault-Tokens automatisch:

- Authentifiziert sich beim Start über AppRole (`role_id` + `secret_id`) oder das konfigurierte Workload-JWT
- Erneuert Tokens bei 50 % ihrer TTL
- Führt bei Antworten 403 Forbidden eine vollständige erneute Authentifizierung durch
- Versucht es alle 30 Sekunden erneut, wenn Vault beim Start nicht erreichbar ist (nicht fatal)

Mit `token_file` übernimmt stattdessen der externe Manager den Lebenszyklus der Tokens, wie oben
beschrieben. Ein fehlender Sink beim Start folgt demselben Wiederverbindungsverhalten des Backends.

### Unterstützung mehrerer Instanzen

Wenn `instance_name` gesetzt ist, sieht rustguac sowohl gemeinsame Einträge als auch Einträge, die auf seine Instanz beschränkt sind:

- Einträge unter `shared/` sind für alle rustguac-Instanzen sichtbar
- Einträge unter `instance/<name>/` sind nur für die genannte Instanz sichtbar

So kann eine Flotte von rustguac-Instanzen gemeinsame Einträge teilen und zugleich instanzspezifische pflegen.

### Eintragstypen

Einträge in den Verbindungen können SSH-, RDP-, VNC-, SPICE-, Proxmox-VE-Konsolen-, Web- oder VDI-Verbindungen sein (siehe [SPICE- und Proxmox-VE-Sitzungen](spice-and-proxmox.md) und [VDI-Desktop-Container](vdi.md)). Jeder Eintrag speichert:

- Verbindungstyp und Ziel (Hostname, Port, URL)
- Anmeldedaten (Benutzername, Passwort, privater Schlüssel)
- Protokollspezifische Einstellungen (Domäne, Sicherheitsmodus, Zertifikat ignorieren, Laufwerk überschreiben)
- **Mehrstufige SSH-Tunnelkette**: optionale geordnete Liste von SSH-Bastion-Hosts, über die geroutet wird (alle Sitzungstypen außer VDI)
- **Nach Anmeldedaten fragen**: Wenn aktiviert, werden Benutzer beim Verbinden nach Benutzername/Passwort gefragt, auch wenn gespeicherte Anmeldedaten vorhanden sind
- **Ohne Passwort verbinden** (RDP und VNC): verbindet ohne Passwort und ohne Nachfrage, für ein Konto oder einen Server ohne Passwort, etwa eine gemeinsame Kiosk- oder Gastanmeldung
- **NLA-Authentifizierungspaket** (nur RDP): erzwingt Kerberos oder NTLM für die NLA-Authentifizierung
- **KDC-URL** (nur RDP): Proxy-URL des Kerberos Key Distribution Center
- **Kopieren deaktivieren / Einfügen deaktivieren**: deaktiviert pro Eintrag unabhängig voneinander das Kopieren aus der Zwischenablage (Server → Client) und das Einfügen (Client → Server) (alle Sitzungstypen)
- **Automatisch ausfüllen** (nur Web): befüllt die native Autofill-Datenbank von Chromium vorab mit Anmeldedaten. Unterstützt die Platzhalter `$USERNAME` und `$PASSWORD`. Für SSO-Weiterleitungsketten können mehrere URL-Einträge konfiguriert werden.
- **Erlaubte Domains** (nur Web): beschränkt, welche Domains der Browser erreichen kann. Alle anderen Domains werden per DNS-Einschränkung blockiert. Nützlich, um den Zugriff von Operatoren auf bestimmte Webanwendungen zu begrenzen.
- **Anmeldeskript** (nur Web): serverseitiges Skript, das nach dem Start von Chromium läuft und komplexe Anmeldeautomatisierung über CDP ermöglicht

### Namensprüfung

Ordner- und Eintragsnamen werden geprüft: nur alphanumerische Zeichen, Bindestriche, Unterstriche und Punkte. Länge 1-64. Zeichen wie `/`, `\` und `..` werden blockiert, um Path Traversal in Vault zu verhindern.

### Abfrage von Anmeldedaten

Einträge in den Verbindungen können so konfiguriert werden, dass Benutzer beim Verbinden nach Anmeldedaten gefragt werden. Das ist nützlich für:

- **Einträge ohne gespeicherte Anmeldedaten**: z. B. RDP-Server, bei denen jeder Benutzer sein eigenes AD-Konto hat. Der Administrator legt den Eintrag nur mit Hostname/Port an, und die Benutzer geben beim Verbinden ihre eigenen Anmeldedaten ein.
- **Einträge mit gespeicherten Anmeldedaten, aber aktivierter Abfrage**: z. B. ein Jump-Host, bei dem die gespeicherten Anmeldedaten als Rückfall dienen, Benutzer aber normalerweise ihre eigenen verwenden sollen.

Die Abfrage der Anmeldedaten erscheint automatisch, wenn:
1. beim Eintrag **Nach Anmeldedaten fragen** aktiviert ist, ODER
2. der Eintrag kein gespeichertes Passwort und keinen privaten Schlüssel hat und nicht auf **Ohne Passwort verbinden** gesetzt ist

Abgefragte Anmeldedaten werden **nie gespeichert**: Sie werden nur für die aktuelle Sitzung verwendet und danach verworfen.

Bei Websitzungen werden abgefragte Anmeldedaten für die Ersetzung beim automatischen Ausfüllen (Platzhalter `$USERNAME`/`$PASSWORD`) und für die Übergabe von Anmeldedaten an Anmeldeskripte verwendet. Einzelheiten finden Sie unter [Webbrowser-Sitzungen](web-sessions.md).

---

## SSH-Tunnel / mehrstufige Jump-Hosts

rustguac kann SSH-, RDP-, VNC-, SPICE-, Proxmox-VE- und Webbrowser-Sitzungen über einen oder mehrere SSH-Bastion-Hosts leiten. Das ist nützlich, wenn der Zielrechner vom rustguac-Server aus nicht direkt erreichbar ist, zum Beispiel für den Zugriff auf einen RDP-Server in einem isolierten Netzsegment über eine Kette von Bastion-Hosts.

### Funktionsweise

Jeder Jump-Host in der Kette baut eine SSH-Verbindung auf und richtet über den SSH-Kanal `direct-tcpip` eine lokale TCP-Portweiterleitung ein. Die Hops werden nacheinander verkettet:

1. **Hop 1**: rustguac verbindet sich per SSH mit `bastion-1:22`, öffnet einen `direct-tcpip`-Kanal zu `bastion-2:22` und lauscht auf einem lokalen TCP-Port
2. **Hop 2**: rustguac verbindet sich per SSH mit `bastion-2:22` (über den lokalen Port von Hop 1), öffnet einen `direct-tcpip`-Kanal zu `target:3389` und lauscht auf einem weiteren lokalen TCP-Port
3. **guacd**: verbindet sich mit dem letzten lokalen Port, der durch die gesamte Kette bis zum Ziel tunnelt

```
rustguac -> [SSH] bastion-1:22 -> [SSH] bastion-2:22 -> [TCP] target:3389
```

Die Kette wird nacheinander aufgebaut (jeder Hop muss verbunden sein, bevor der nächste startet) und beim Ende der Sitzung in umgekehrter Reihenfolge abgebaut.

### Konfiguration

#### Einträge in den Verbindungen

Administratoren konfigurieren Jump-Hosts pro Eintrag im Verbindungseditor. Klicken Sie auf „+ Jump-Host hinzufügen“, um der Kette Hops hinzuzufügen. Jeder Hop hat eigene Anmeldedaten (Benutzername + Passwort oder privater Schlüssel). Ein Flussdiagramm zeigt den Tunnelpfad an.

Die Anmeldedaten der Jump-Hosts werden zusammen mit den übrigen Anmeldedaten des Eintrags in Vault gespeichert und nie an den Browser gesendet. Beim Bearbeiten eines Eintrags bleiben vorhandene Passwörter und Schlüssel der Hops erhalten, wenn das Bearbeitungsformular sie weglässt (Zusammenführung der Anmeldedaten pro Hop anhand des Index).

#### Ad-hoc-Verbindungen

Power-User können einer Ad-hoc-Verbindung (**Mit Host verbinden** (neben dem Suchfeld auf jeder Seite)) Jump-Hosts hinzufügen; sie verwendet denselben Eintragseditor: Klicken Sie im Abschnitt „SSH-Tunnel / Jump-Hosts“ auf „+ Jump-Host hinzufügen“. Für Nicht-Administratoren muss der erste Jump-Host innerhalb von `ssh_allowed_networks` liegen.

### Anmeldedaten pro Hop

Jeder Hop in der Kette unterstützt eine unabhängige Authentifizierung:

| Feld | Beschreibung |
|-------|-------------|
| `hostname` | Hostname des SSH-Bastion-Hosts (erforderlich) |
| `port` | SSH-Port (Standard: 22) |
| `username` | SSH-Benutzername (erforderlich) |
| `password` | SSH-Passwort |
| `private_key` | Privater OpenSSH-Schlüssel im PEM-Format |

Pro Hop sollte mindestens `password` oder `private_key` angegeben werden.

### Unterstützte Sitzungstypen

| Sitzungstyp | Jump-Hosts unterstützt | Hinweise |
|-------------|---------------------|-------|
| SSH | Ja | Der Tunnel leitet zum SSH-Ziel weiter |
| RDP | Ja | Der Tunnel leitet zum RDP-Ziel weiter |
| VNC | Ja | Der Tunnel leitet zum VNC-Ziel weiter |
| Web | Ja | Der Tunnel leitet zu Host:Port der URL weiter; die URL wird in `127.0.0.2:{tunnel_port}` umgeschrieben |
| SPICE | Ja | Der Tunnel leitet zum SPICE-Host weiter; bei aktiviertem TLS zu `tls_port` (oder `port`, wenn kein TLS-Port gesetzt ist), sonst zu `port`. Siehe [SPICE und Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| Proxmox VE | Ja | Zwei Tunnel: einer zur PVE-API, einer zum SPICE-Proxy, den Proxmox zurückgibt, jeweils durch die Kette. Siehe [SPICE und Proxmox VE](spice-and-proxmox.md#ssh-tunnels-and-jump-hosts) |
| VDI | Nicht zutreffend | Der Container läuft auf dem rustguac-Host, daher blenden der Verbindungseditor und die Seite Sitzungen den Jump-Host-Abschnitt für VDI aus |

**Umschreiben der URL bei Websitzungen:** Wenn für eine Webbrowser-Sitzung Jump-Hosts konfiguriert sind, leitet der SSH-Tunnel zu Host und Port der URL weiter (abgeleitet aus dem Schema: 80 für HTTP, 443 für HTTPS, oder ein expliziter Port). Die an Chromium übergebene URL wird in `{scheme}://127.0.0.2:{tunnel_port}{path}` umgeschrieben. Daher zeigen HTTPS-Ziele Zertifikatswarnungen an, da der Hostname nicht mehr zum Zertifikat passt. In der Sitzungsliste wird weiterhin die ursprüngliche URL angezeigt.

**Proxmox VE über Jump-Hosts:** rustguac öffnet für die Konsolenanfrage eine Tunnelkette zur PVE-API (`proxmox_url`, Port 8006, wenn die URL keinen angibt), dann eine zweite Kette zum SPICE-Proxy, der in der Konsolenantwort genannt wird (Port 3128, wenn sie keinen angibt), und richtet guacd auf diese lokale Weiterleitung aus. Der API-Aufruf nennt weiterhin den API-Host, daher wird sein Zertifikat wie bei einer direkten Verbindung geprüft (siehe [TLS-Prüfung für Proxmox](spice-and-proxmox.md#tls-verification-for-proxmox)). Die SPICE-TLS-Verbindung wird innerhalb des `CONNECT` des Proxys transportiert, sodass bei aktiviertem `proxmox_verify_tls` das Zertifikat des SPICE-Servers weiterhin gegen die CA des Clusters geprüft wird.

**Allowlists:** Bei konfigurierten Jump-Hosts löst der Bastion-Host das Ziel auf, nicht rustguac, daher wird das Ziel nicht gegen die lokalen Netzwerk-Allowlists geprüft. Bei Ad-hoc-Sitzungen von Nicht-Administratoren wird stattdessen der erste Jump-Host gegen `ssh_allowed_networks` geprüft; Jump-Hosts in Verbindungseinträgen und in von Administratoren erstellten Sitzungen werden nicht geprüft. Siehe [Netzwerk-Allowlists](security.md#network-allowlists-ssrf-protection).

### Abwärtskompatibilität

Die alten flachen Jump-Host-Felder (`jump_host`, `jump_port`, `jump_username`, `jump_password`, `jump_private_key`) werden in der API und in bestehenden Vault-Einträgen weiterhin akzeptiert. Sind sie vorhanden, werden sie automatisch in ein Array `jump_hosts` mit einem Element umgewandelt. Das Array `jump_hosts` hat Vorrang, wenn beides angegeben ist.

### Fehlerbehandlung

Tunnelfehler enthalten zur leichteren Fehlersuche den Index des Hops. Schlägt zum Beispiel in einer Kette mit 3 Hops der Verbindungsaufbau von Hop 2 fehl, nennt die Fehlermeldung ausdrücklich „hop 2“. Schlägt ein Hop fehl, werden alle zuvor aufgebauten Hops sauber abgebaut.

---

## Pre-Connect-Skripte

Ein gespeicherter Eintrag kann ein Skript ausführen, bevor rustguac sich damit verbindet, zum Beispiel um eine meist ausgeschaltete VM über die API ihres Anbieters einzuschalten ([#329](https://github.com/sol1/rustguac/issues/329)). Wake-on-LAN deckt Hosts ab, deren Netzwerkkarte auf ein Magic Packet aufwacht; ein Skript deckt alles andere ab.

Der Eintrag nennt nur den Namen des Skripts. Skripte liegen in `pre_connect_scripts_dir` (Standard `/opt/rustguac/pre-connect`), und nur ausführbare Dateien in diesem Verzeichnis können laufen; das Bearbeiten von Verbindungen erlaubt also niemandem, ein beliebiges Programm auszuführen. Das Verzeichnis sollte root gehören und für den Benutzer `rustguac` nicht beschreibbar sein:

```bash
sudo install -d -m 0755 /opt/rustguac/pre-connect
sudo install -m 0755 power-on.sh /opt/rustguac/pre-connect/
```

Wählen Sie das Skript im Eintragseditor unter **Vor dem Verbinden ausführen** (`pre_connect_script` in der API). Es läuft, wenn sich jemand mit dem Eintrag verbindet, aus den Verbindungen oder über einen Quick-Connect-Link, bevor die Sitzung angelegt wird, und nicht erneut bei einem wiederholten Klick, der dieselbe ausstehende Sitzung wiederverwendet. Es läuft nie für eine Ad-hoc-Verbindung oder für einen VDI-Desktop.

### Was das Skript erhält

- **stdin:** JSON mit `scope`, `folder`, `entry`, `protocol`, `session_type`, `hostname`, `port` (der des Eintrags oder der Standardport des Protokolls, wenn er keinen setzt: 22, 3389, 5900) und `user` (wer sich verbindet). Nie die Anmeldedaten des Eintrags.
- **Umgebung:** dieselben Angaben als `RUSTGUAC_SCOPE`, `RUSTGUAC_FOLDER`, `RUSTGUAC_ENTRY`, `RUSTGUAC_PROTOCOL`, `RUSTGUAC_SESSION_TYPE`, `RUSTGUAC_HOSTNAME`, `RUSTGUAC_PORT` und `RUSTGUAC_USER`, dazu `PATH`, `LANG` und `HOME`. Nichts weiter aus der Umgebung von rustguac wird weitergegeben (sie enthält Secrets wie `VAULT_SECRET_ID`); ein Skript, das ein API-Token braucht, liest es daher aus einer eigenen Datei.
- Es läuft als Benutzer `rustguac`, in einer eigenen Prozessgruppe, im Skriptverzeichnis.

### Was es entscheidet

- **Exit-Code 0:** Die Verbindung wird aufgebaut.
- **Alles andere:** Die Verbindung schlägt fehl mit `pre-connect script "power-on.sh" failed (exit N): <last line of stderr>`; schreiben Sie also eine Begründung für den Benutzer nach stderr. Die gesamte Ausgabe auf stderr landet im Log von rustguac.
- **Läuft nach `pre_connect_timeout_secs` noch** (Standard 120): Das Skript und alles, was es gestartet hat, wird beendet, und die Verbindung schlägt fehl.

Die Verbindung wartet auf das Skript. Ein Skript, das eine VM startet, sollte daher auch warten, bis sie antwortet (siehe unten), statt eine feste Zeit zu schlafen.

### Beispiel: eine Proxmox-VM starten

```bash
#!/bin/bash
# /opt/rustguac/pre-connect/power-on.sh
# Startet die nach dem Eintrag benannte VM und wartet, bis ihr RDP- oder SSH-Port antwortet.
set -euo pipefail
PVE=https://pve.example.com:8006
TOKEN=$(cat /etc/rustguac-pre-connect/pve-token)   # PVEAPIToken=user@pve!rustguac=...
VMID=$(case "$RUSTGUAC_ENTRY" in win11) echo 101 ;; build01) echo 102 ;; *) echo "no VM for $RUSTGUAC_ENTRY" >&2; exit 2 ;; esac)
NODE=pve1

status=$(curl -fsS -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/current" | jq -r .data.status)
if [ "$status" != running ]; then
    curl -fsS -X POST -H "Authorization: $TOKEN" "$PVE/api2/json/nodes/$NODE/qemu/$VMID/status/start" >/dev/null
fi
for _ in $(seq 1 90); do
    if timeout 1 bash -c "</dev/tcp/$RUSTGUAC_HOSTNAME/$RUSTGUAC_PORT" 2>/dev/null; then exit 0; fi
    sleep 1
done
echo "VM $VMID started but $RUSTGUAC_HOSTNAME:$RUSTGUAC_PORT is not answering yet, try again in a minute" >&2
exit 1
```

## RDP-Kerberos-NLA-Authentifizierung

rustguac enthält ein gepatchtes guacd mit Unterstützung für Kerberos-NLA (Network Level Authentication). Damit können sich RDP-Verbindungen per Kerberos statt NTLM authentifizieren, was wichtig ist, da Microsoft NTLM schrittweise abschafft.

### Hintergrund

Windows-NLA (Network Level Authentication) handelt das Authentifizierungsprotokoll normalerweise aus. Standardmäßig wird dabei in der Regel NTLM verwendet. Microsoft hat eine mehrstufige Abkündigung von NTLM angekündigt:

- **Phase 1** (aktuell): Überwachung und Sensibilisierung
- **Phase 2** (2. Halbjahr 2026): neue Kerberos-Funktionen, NTLMv1 standardmäßig blockiert
- **Phase 3** (künftig): NTLM standardmäßig deaktiviert

AD-Konten in der Sicherheitsgruppe **Protected Users** können NTLM bereits jetzt überhaupt nicht verwenden. Die Einstellung `auth_pkg` erzwingt Kerberos für NLA; das sichert die Kompatibilität, während NTLM abgekündigt wird, und ermöglicht Verbindungen mit Konten aus Protected Users.

### Funktionsweise

FreeRDP implementiert keinen eigenen Kerberos-Stack. Die Kette lautet:

```
guacd -> libfreerdp3 -> libwinpr3 (SSPI/Negotiate) -> libgssapi_krb5 -> libkrb5 (MIT Kerberos)
```

Die WinPR-Schicht von FreeRDP implementiert Windows-SSPI auf Basis der MIT-Kerberos-Bibliotheken des Systems. Sie liest also `/etc/krb5.conf`, verwendet den Credential-Cache des Systems und berücksichtigt die Umgebungsvariablen `KRB5_CONFIG` und `KRB5_TRACE`. Benutzername und Passwort sind weiterhin erforderlich: Kerberos ersetzt das Authentifizierungsprotokoll auf der Leitung (NTLM -> Kerberos), nicht die Eingabe der Anmeldedaten.

### Konfiguration pro Eintrag

Diese Einstellungen werden pro Verbindungseintrag in der Administrationsoberfläche konfiguriert:

| Einstellung | Werte | Beschreibung |
|---------|--------|-------------|
| **NLA-Authentifizierungspaket** | `(default)`, `ntlm`, `kerberos` | Erzwingt eine bestimmte NLA-Authentifizierungsmethode. Der Standard lässt Client und Server aushandeln. |
| **KDC-URL** | URL | URL des KDC oder KDC-Proxys. Überschreibt DNS-SRV und krb5.conf für die KDC-Ermittlung. |
| **Nach Anmeldedaten fragen** | Kontrollkästchen | Fragt Benutzer beim Verbinden nach Benutzername/Passwort/Domäne. |
| **Ohne Passwort verbinden** | Kontrollkästchen | Verbindet mit dem Benutzernamen des Eintrags ohne Passwort und ohne Nachfrage, für ein Konto ohne Passwort, etwa eine gemeinsame Kiosk- oder Gastanmeldung. Windows lehnt Netzwerkanmeldungen an Konten mit leerem Passwort ab, sofern die Richtlinie "Konten: Lokale Kontenverwendung von leeren Kennwörtern auf Konsolenanmeldung beschränken" nicht deaktiviert ist. |

### Systemvoraussetzungen

#### Pakete

Unter Debian 13 sind die Kerberos-Laufzeitbibliotheken (`libkrb5-3`, `libgssapi-krb5-2`) bereits als Abhängigkeiten von FreeRDP 3 (`libwinpr3-3`) installiert. Für Kerberos sind keine zusätzlichen Pakete erforderlich.

Für **Tests und Fehlersuche** installieren Sie die Kerberos-Benutzerwerkzeuge:

```bash
apt install krb5-user
```

Das stellt `kinit`, `klist` und `kdestroy` bereit und legt bei der Installation `/etc/krb5.conf` an.

#### Netzwerkanforderungen

| Port | Richtung | Zweck |
|------|-----------|---------|
| TCP 88 | guacd -> Domain Controller | Kerberos AS-REQ/TGS-REQ |
| TCP 443 | guacd -> KDC-Proxy | HTTPS-Tunnel zum KDC-Proxy (nur bei Verwendung von `kdc-url`) |
| TCP 3389 | guacd -> RDP-Ziel | RDP-Verbindung |

Bei Verwendung einer **KDC-Proxy-URL** (`kdc-url`) ist kein direkter Zugriff auf Port 88 nötig. Das KDC-Proxy-Protokoll tunnelt Kerberos-Nachrichten über HTTPS und eignet sich daher ideal für Umgebungen, in denen der guacd-Server in einem anderen Netz als der Domain Controller steht.

#### Zeitsynchronisation

Kerberos toleriert standardmäßig eine Zeitabweichung von **5 Minuten**. Stellen Sie sicher, dass NTP auf dem rustguac-Server konfiguriert ist:

```bash
timedatectl status   # prüfen, ob die Zeit synchronisiert ist
```

#### DNS-Anforderungen

**Der Hostname des RDP-Ziels MUSS ein vollqualifizierter Domainname (FQDN) sein.** Kerberos bildet aus dem Hostnamen einen Service Principal Name (`TERMSRV/server.example.com@REALM`). Mit IP-Adressen oder NetBIOS-Kurznamen schlägt der Bezug des Kerberos-Tickets fehl.

Für die automatische KDC-Ermittlung (ohne `kdc-url` oder `krb5.conf`) benötigt die Domäne DNS-SRV-Einträge:

```
_kerberos._tcp.EXAMPLE.COM.  SRV  0 0 88  dc1.example.com.
```

Der guacd-Server selbst muss nicht Mitglied der Domäne sein: Er braucht nur Netzwerkzugriff auf das KDC.

### KDC-Ermittlung: drei Optionen

FreeRDP/libkrb5 findet das KDC in dieser Rangfolge:

**Option 1: KDC-Proxy-URL (am einfachsten für entfernte Netze)**

Setzen Sie das Feld **KDC-URL** des Verbindungseintrags auf Ihren KDC-Proxy-Endpunkt (z. B. `https://dc.example.com/KdcProxy`). Damit werden DNS-SRV und krb5.conf vollständig umgangen. Der KDC-Proxy-Dienst von Windows Server kann diese Rolle übernehmen.

**Option 2: DNS-SRV-Einträge (am einfachsten im selben Netz)**

Wenn der guacd-Server die DNS-Server der Domäne verwendet und SRV-Einträge `_kerberos._tcp.REALM` vorhanden sind, ermittelt Kerberos das KDC automatisch. Auf dem guacd-Host ist keine Konfiguration nötig.

**Option 3: /etc/krb5.conf (explizite Konfiguration)**

Wenn keine DNS-SRV-Einträge verfügbar sind und Sie keinen KDC-Proxy verwenden, legen Sie `/etc/krb5.conf` an:

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    udp_preference_limit = 1

[realms]
    EXAMPLE.COM = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }
    example.com = {
        kdc = tcp/dc1.example.com
        admin_server = dc1.example.com
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

Wichtige Hinweise zu krb5.conf:

- **Definieren Sie Realms in Groß- UND Kleinschreibung**: GSSAPI unter Linux unterscheidet Groß- und Kleinschreibung (anders als Windows)
- **Verwenden Sie das Präfix `tcp/`** für KDC-Einträge, um TCP als Transport zu erzwingen (vermeidet Probleme mit der Größe von UDP-Antworten)
- **Eine fehlerhafte krb5.conf ist schlimmer als keine**: Verweist krb5.conf auf nicht erreichbare KDCs, kann FreeRDP 3 bei der Authentifizierung **unbegrenzt hängen** (Deadlock in der SSPI/Negotiate-Schicht). Löschen oder korrigieren Sie jede veraltete krb5.conf.

### Format des Benutzernamens

Verwenden Sie für Benutzernamen das **UPN-Format**: `user@EXAMPLE.COM` (z. B. `jdoe@CORP.EXAMPLE.COM`). Das funktioniert mit GSSAPI unter Linux zuverlässiger als das Format `DOMAIN\user`.

Das Feld **Domäne** sollte den Namen der AD-Domäne enthalten (z. B. `EXAMPLE.COM`).

### Beispiel: Kerberos-RDP-Eintrag

Legen Sie einen Verbindungseintrag an mit:

- **Typ**: RDP
- **Hostname**: `fileserver.corp.example.com` (muss ein FQDN sein)
- **Port**: 3389
- **Sicherheit**: NLA
- **NLA-Authentifizierungspaket**: Kerberos
- **KDC-URL**: `https://dc.corp.example.com/KdcProxy` (wenn das KDC nicht direkt erreichbar ist)
- **Nach Anmeldedaten fragen**: aktiviert (Benutzer geben ihre eigenen AD-Anmeldedaten ein)
- **Domäne**: `CORP.EXAMPLE.COM`

Wenn sich ein Benutzer verbindet, wird er nach Benutzername, Passwort und Domäne gefragt. Die Verbindung authentifiziert sich per Kerberos-NLA am Ziel.

### Details zum guacd-Patch

Die Kerberos-NLA-Unterstützung stammt aus dem Patch `002-kerberos-nla.patch`, der dem RDP-Handler von guacd drei Verbindungsparameter hinzufügt:

| Parameter | Einstellung in FreeRDP 3 | Beschreibung |
|-----------|-------------------|-------------|
| `auth-pkg` | `AuthenticationPackageList` | `kerberos` setzt `!ntlm,kerberos`; `ntlm` setzt `ntlm,!kerberos`; leer handelt aus |
| `kdc-url` | `KerberosKdcUrl` | URL des KDC oder KDC-Proxys: überschreibt DNS-SRV und krb5.conf |
| `kerberos-cache` | `KerberosCache` | Pfad zu einer Credential-Cache-Datei (ccache): für fortgeschrittene Anwendungsfälle |

Dieser Patch basiert auf der Upstream-Arbeit [GUACAMOLE-2057](https://issues.apache.org/jira/browse/GUACAMOLE-2057) (guacamole-server PR #581), angepasst für FreeRDP 3.x unter Debian 13. Unterschiede zu Upstream: Der Codepfad für FreeRDP 2 wurde entfernt, ein Speicherleck in `guac_strdup()` behoben und Tippfehler korrigiert.

### Fehlerbehebung

**Aktivieren Sie das Kerberos-Tracing**, indem Sie Folgendes zur Umgebungsdatei von rustguac hinzufügen:

```bash
echo 'KRB5_TRACE=/dev/stderr' >> /opt/rustguac/env
sudo systemctl restart rustguac
# Trace-Ausgabe anzeigen:
journalctl -u rustguac -f
```

**Testen Sie Kerberos manuell** vom guacd-Server aus:

```bash
# DNS-SRV-Einträge prüfen
dig SRV _kerberos._tcp.EXAMPLE.COM

# Bezug eines Tickets testen
kinit user@EXAMPLE.COM
klist

# RDP direkt mit xfreerdp3 testen
xfreerdp3 /v:server.example.com /u:user@EXAMPLE.COM /d:EXAMPLE.COM \
  /auth-pkg-list:'!ntlm,kerberos' /cert:ignore
```

**Häufige Probleme:**

| Problem | Ursache | Lösung |
|---------|-------|-----|
| Verbindung hängt unbegrenzt | Fehlerhafte `/etc/krb5.conf` mit nicht erreichbaren KDC-Einträgen | krb5.conf löschen oder korrigieren, oder stattdessen `kdc-url` verwenden |
| „Authentication failed“ | Falsches Format des Benutzernamens, nicht erreichbares KDC oder falsche Domäne | UPN-Format verwenden (`user@REALM`), Erreichbarkeit des KDC prüfen |
| „Clock skew too great“ | Zeit um mehr als 5 Minuten abweichend | NTP konfigurieren: `timedatectl set-ntp true` |
| Kerberos schlägt fehl, kein Rückfall auf NTLM | `auth-pkg` auf `kerberos` gesetzt deaktiviert NTLM | Kerberos-Einrichtung korrigieren oder den Standard (Aushandeln) verwenden, um einen Rückfall zu erlauben |
| „Cannot resolve host“ / SPN-Fehler | RDP-Hostname ist eine IP-Adresse oder ein Kurzname | FQDN verwenden (z. B. `server.example.com` statt `server` oder `10.0.1.5`) |
| TGT gelingt, aber TGS schlägt fehl | SPN passt nicht: Hostname stimmt nicht mit dem AD-Computerobjekt überein | Prüfen, ob der Hostname dem DNS-Namen des AD-Computerkontos entspricht |

---

## Laufwerk / Dateiübertragung / LUKS-Verschlüsselung

rustguac unterstützt die Dateiübertragung für RDP- und SSH-Sitzungen.

### RDP-Laufwerksumleitung

Ist das Laufwerk aktiviert, erhält jede RDP-Sitzung ein eigenes Verzeichnis unter `drive_path`. guacd bindet es als virtuelles Laufwerk ein, das in der entfernten Windows-Sitzung sichtbar ist (z. B. „Shared Drive“ im Explorer).

- Dateien sind **temporär**: Das Sitzungsverzeichnis wird beim Ende der Sitzung gelöscht (konfigurierbar)
- Das Laufwerk erscheint in der Windows-Sitzung als Netzlaufwerk
- Upload und Download lassen sich unabhängig voneinander aktivieren/deaktivieren

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
drive_name = "Shared Drive"
allow_download = true
allow_upload = true
cleanup_on_close = true
retention_secs = 0

[rdp]
allow_printing = false
printing_method = "download" # oder "trigger_print", um den lokalen Druckdialog des Browsers zu öffnen
```

#### Bereinigungsverhalten

| Einstellung | Standard | Wirkung |
|---------|---------|-------------|
| `cleanup_on_close` | `true` | Ob das Laufwerksverzeichnis der Sitzung beim Ende der Sitzung entfernt wird. Setzen Sie den Wert auf `false`, um die Dateien auf der Festplatte zu belassen (weiterhin beschränkt auf das Unterverzeichnis mit der Sitzungs-UUID unter `drive_path`). |
| `retention_secs` | `0` | Bei `cleanup_on_close = true` die Wartezeit nach dem Sitzungsende, bevor das Verzeichnis entfernt wird. `0` entfernt es sofort. **Hat keine Wirkung bei `cleanup_on_close = false`**: Ohne Bereinigung startet der Aufbewahrungs-Timer nie. |

Jede Sitzung erhält unter `drive_path` ein eigenes Unterverzeichnis, das nach der Sitzungs-UUID benannt ist, sodass Dateien auch bei `cleanup_on_close = false` nicht *sitzungsübergreifend* erhalten bleiben. Eine sitzungsübergreifende Persistenz (ein Modell mit „persönlichem Laufwerk“) wird derzeit nicht unterstützt; die Option steuert nur, ob die Dateien einer beendeten Sitzung auf der Festplatte verbleiben.

### SSH-SFTP

Bei SSH-Sitzungen erfolgt die SFTP-Dateiübertragung über guacd direkt zwischen dem Browser und dem SSH-Zielserver. Auf dem rustguac-Server werden keine Dateien gespeichert.

### LUKS-Verschlüsselung

Für den RDP-Laufwerksspeicher kann `drive_path` auf einem LUKS-verschlüsselten Volume liegen. Der Schlüssel wird in Vault gespeichert, und das Volume ist nur entsperrt, solange rustguac läuft.

```toml
[drive]
enabled = true
drive_path = "/mnt/rustguac-drives"
luks_device = "/opt/rustguac/drives.luks"
luks_name = "rustguac-drives"
luks_key_path = "rustguac/luks-key"
```

#### LUKS-Lebenszyklus

Beim Start:
1. Schlüssel aus Vault KV lesen
2. LUKS-Container über `sudo cryptsetup open --type luks --key-file=-` öffnen
3. Das gemappte Gerät unter `drive_path` einhängen
4. Eigentümer auf den Benutzer rustguac setzen

Beim Herunterfahren:
1. Das Volume aushängen
2. Den LUKS-Container über `sudo cryptsetup close` schließen

Der Schlüssel wird cryptsetup über stdin übergeben, nie auf der Kommandozeile und nie auf die Festplatte geschrieben.

#### Einrichtung

Führen Sie das interaktive Einrichtungsskript aus:

```bash
sudo /opt/rustguac/bin/drive-setup.sh
```

Es legt die LUKS-Containerdatei an, erzeugt einen zufälligen Schlüssel, speichert ihn in Vault und konfiguriert die nötigen sudoers-Regeln.

#### sudoers-Regeln

Der Benutzer rustguac benötigt für die LUKS-Operationen bestimmte sudo-Berechtigungen. Diese werden automatisch in `/etc/sudoers.d/rustguac-drive` installiert:

```
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup open --type luks --key-file=- <device> <name>
rustguac ALL=(root) NOPASSWD: /usr/sbin/cryptsetup close <name>
rustguac ALL=(root) NOPASSWD: /usr/bin/mount -o nosuid\,nodev\,noexec /dev/mapper/<name> <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/umount <mount_point>
rustguac ALL=(root) NOPASSWD: /usr/bin/chown -h <uid>\:<gid> <mount_point>
```

`<uid>` und `<gid>` sind die numerischen IDs des Benutzers rustguac (`id -u rustguac`, `id -g rustguac`). Jede Regel ist ein exakter Befehl. Verwenden Sie darin nie einen Platzhalter (`*`): In sudoers passt ein Platzhalter auch auf Leerzeichen, daher erlaubt eine Regel wie `chown *:* <mount_point>` dem Benutzer rustguac, beliebige Dateien an den Befehl anzuhängen und sie zu übernehmen, womit er root wird. drive-setup.sh vor 1.17.4 hat eine solche Regel installiert; ein Upgrade des Pakets schreibt sie neu. Die LUKS-Containerdatei gehört root, da nur `sudo cryptsetup` sie öffnet. `mount` und `chown` folgen symbolischen Links, daher muss der Einhängepunkt in Verzeichnissen liegen, die root gehören und für andere Benutzer nicht beschreibbar sind (wie beim Standard `/mnt/rustguac-drives`); an anderer Stelle hängt rustguac nicht ein. Wenn Sie diese Regeln von Hand in einer anderen Datei als `/etc/sudoers.d/rustguac-drive` angelegt haben, ersetzen Sie sie beim Upgrade auf 1.17.4 durch die obigen: Der mount-Befehl übergibt jetzt `-o nosuid,nodev,noexec`, was ältere Regeln nicht erlauben.

---

## HAProxy als Reverse-Proxy

Eine Beispielkonfiguration für HAProxy liegt in `haproxy.example.cfg`. Dies ist das empfohlene Muster für den Produktivbetrieb.

Für nginx, Caddy, Apache und Traefik siehe [reverse-proxies.md](reverse-proxies.md); beachten Sie dort auch die dokumentierte Stolperfalle mit `%2F`, falls bei verschachtelten Unterordnern 404-Fehler auftreten.

### Funktionen

- **TLS-Terminierung** an HAProxy mit modernen Cipher-Suites (TLS 1.2+, ECDHE)
- **Weiterleitung von HTTP auf HTTPS**
- **Behandlung von X-Forwarded-For**: entfernt eingehende Header und fügt die echte Client-IP hinzu
- **WebSocket-Unterstützung**: `timeout tunnel 8h` für langlebige Sitzungen und `h2-workaround-bogus-websocket-clients`, um WebSockets auf HTTP/1.1 zu halten (ohne diese Option brechen Firefox-Sitzungen bei aktiviertem HTTP/2 ab; siehe [reverse-proxies.md](reverse-proxies.md#websockets-over-http2))
- **Health-Checks** gegen `/api/health`
- **Schutz vor Slowloris**: `timeout http-request 10s`
- **HSTS-Header**: `max-age=31536000; includeSubDomains`

### Minimales Beispiel

```
frontend https
    bind *:443 ssl crt /etc/ssl/private/rustguac.pem alpn h2,http/1.1
    bind *:80
    http-request redirect scheme https unless { ssl_fc }
    http-request del-header X-Forwarded-For
    option forwardfor
    default_backend rustguac

backend rustguac
    option httpchk GET /api/health
    server rustguac 127.0.0.1:8089 ssl verify none check inter 30s
```

rustguac muss der IP-Adresse von HAProxy vertrauen:

```toml
trusted_proxies = ["127.0.0.1/32"]
```

### Doppeltes TLS

In der Standardkonfiguration wird der Verkehr auf dem Loopback-Interface doppelt verschlüsselt:
1. HAProxy terminiert die TLS-Verbindung des Clients
2. HAProxy verbindet sich per TLS mit rustguac (mit dem eigenen selbstsignierten Zertifikat von rustguac)

Das ist doppelte Absicherung für Umgebungen, in denen selbst der Loopback-Verkehr verschlüsselt sein soll.

---

## Knocknoc Zero-Trust-Zugriff

[Knocknoc](https://knocknoc.io) bietet identitätsbasierte Netzwerkzugriffskontrolle. Die Integration arbeitet auf der HAProxy-Ebene: knocknoc-agent fügt Client-IPs über den Admin-Socket dynamisch zu HAProxy-ACLs hinzu und entfernt sie wieder.

### Funktionsweise

1. Der Benutzer authentifiziert sich über Knocknoc (SSO, MFA usw.)
2. knocknoc-agent fügt die IP des Benutzers über den Admin-Socket zur HAProxy-ACL #600 hinzu
3. HAProxy erlaubt den Zugriff auf die Anmeldeseite (nur Pfad `/`)
4. Der Benutzer meldet sich per OIDC an (die eigene Authentifizierungsschicht von rustguac)
5. Wenn die Knocknoc-Sitzung abläuft, wird die IP aus der ACL entfernt

### Was geschützt wird

Nur die Startseite (`/`) ist durch Knocknoc geschützt. Alle anderen Pfade werden an die eigene Authentifizierung von rustguac durchgereicht:

- `/api/*`: Authentifizierung per API-Schlüssel oder OIDC-Sitzung
- `/auth/*`: OIDC-Ablauf für Anmeldung/Callback
- `/ws/*`: WebSocket-Verbindungen (Sitzungsauthentifizierung)
- `/share/*`: Freigabelinks (Authentifizierung per Freigabe-Token)

So funktionieren OIDC-Callbacks und Freigabelinks auch dann, wenn sich der Benutzer nicht über Knocknoc authentifiziert hat, während die Anmeldeoberfläche vor Scannern und Bots verborgen bleibt.

### HAProxy-Konfiguration

```
# Admin-Socket für knocknoc-agent
stats socket /run/haproxy/admin.sock mode 0660 level admin

# Dynamische ACL (ACL-ID 600 muss zur Knocknoc-Konfiguration passen)
acl knoc_rustguac src -u 600
acl is_root path /

# Nur die Startseite schützen
use_backend rustguac if is_rustguac is_root knoc_rustguac
use_backend denied   if is_rustguac is_root
use_backend rustguac if is_rustguac
```

### ACL-Status prüfen

```bash
echo "show acl #600" | socat stdio /run/haproxy/admin.sock
```
