---
source_sha256: 818bb1627e71928c7b53eccfd557846eb908af02546b88453dc3e2c75ae8d9ee
---

# Интеграция с NetBox

rustguac интегрируется с [NetBox](https://netbox.dev/), обеспечивая доступ к удалённой консоли в один клик прямо со страниц устройств. Плагин для NetBox не требуется - интеграция использует встроенные механизмы NetBox: Custom Links, Custom Fields и Event Rules.

**Примечание:** шаблоны Custom Links и тела Webhook в NetBox используют синтаксис **Jinja2**. Аргументы фильтров указываются в круглых скобках - `default('ssh')`, а не через двоеточие как в Django (`default:'ssh'`). Доступны только стандартные фильтры Jinja2 (например, `lower`, `default`, `split`). Фильтры Ansible вроде `regex_replace` и фильтры Django вроде `cut` **недоступны**. Custom Links обращаются к пользовательским полям через `object.cf.field_name`, а шаблоны тела Webhook - через `data.custom_fields.field_name` (формат REST API).

## Пользовательские поля (Custom Fields)

Перейдите в **Customization > Custom Fields** и создайте следующие поля. Назначьте каждое на **dcim > device** (а также **virtualization > virtual machine**, если используете ВМ).

| Имя | Тип | По умолчанию | Описание |
|-----|-----|--------------|----------|
| `console_enabled` | Boolean | false | Включает ссылки удалённой консоли на странице устройства |
| `console_mode` | Selection: `addressbook`, `adhoc` | - | Способ подключения: через запись Подключений (учётные данные в Vault) или ad-hoc (напрямую по IP) |
| `remote_protocol` | Selection: `ssh`, `rdp`, `vnc`, `web` | - | Протокол для ad-hoc подключений и основной протокол синхронизируемой записи |
| `remote_port` | Integer | - | Переопределение порта для `remote_protocol` (оставьте пустым для порта по умолчанию) |
| `remote_protocols` | Multiple selection: `ssh`, `rdp`, `vnc`, `web` | - | Опционально. Дополнительные протоколы для синхронизируемой записи помимо `remote_protocol` (см. [Мультипротокольные записи](#multi-protocol-entries)) |
| `remote_ports` | JSON | - | Опционально. Порты для протоколов с нестандартным портом, например `{"ssh": 2222, "web": 8443}` |

Поле `console_enabled` служит главным выключателем - пока оно не отмечено, ссылки не отображаются. Поле `console_mode` определяет, какая ссылка будет показана:

- **`addressbook`** - подключение через запись Подключений в Vault. Учётные данные хранятся в Vault и никогда не передаются в URL. Требуется совпадающее имя записи (имя устройства в нижнем регистре). Минимальная роль: **operator**.
- **`adhoc`** - подключение напрямую к основному IP-адресу устройства. Сохранённые учётные данные не используются - пользователь увидит запрос логина guacd. Минимальная роль: **poweruser**.

## Пользовательские ссылки (Custom Links)

Создайте **две** ссылки Custom Links в разделе **Customization > Custom Links**. Каждая ссылка отображается только при совпадении `console_mode`, поэтому на странице устройства будет видна только одна из них.

### Ссылка 1: Консоль через Подключения (зелёная)

| Настройка | Значение |
|-----------|----------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Console |
| Button class | Green |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'addressbook' %}Console{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?scope=shared&folder=production&entry={{ object.name | lower }}
```

Замените `production` на имя вашей папки Подключений. Имя записи в Vault должно совпадать с именем устройства в нижнем регистре.

Эта ссылка открывает основной протокол записи. Чтобы предложить каждый протокол [мультипротокольной записи](#multi-protocol-entries), добавьте `&protocol=<name>` (имя протокола совпадает с его типом, если не задано иное, например `ssh`). Создайте по одной Custom Link на протокол с одинаковым **Group name** (например, `Console`), и NetBox объединит их в выпадающий список Console:

| Name | Group name | Link text | Окончание Link URL |
|------|------------|-----------|--------------------|
| Console SSH | Console | `{% if object.cf.console_enabled and object.cf.console_mode == 'addressbook' and ('ssh' == (object.cf.remote_protocol or 'ssh') or 'ssh' in (object.cf.remote_protocols or [])) %}SSH{% endif %}` | `&protocol=ssh` |
| Console RDP | Console | то же, с `'rdp'` | `&protocol=rdp` |
| Console Web | Console | то же, с `'web'` | `&protocol=web` |

Ссылка с именем протокола, к которому у пользователя нет доступа (см. [доступ к записям и протоколам](roles-and-access-control.md#entry-and-protocol-access)), сообщит, что у записи нет такого протокола - так же, как для несуществующего протокола.

### Ссылка 2: Ad-hoc SSH (синий контур)

| Настройка | Значение |
|-----------|----------|
| Content Types | dcim > device, virtualization > virtual machine |
| Name | Quick SSH |
| Button class | Blue (outline) |
| New window | Yes |

**Link text:**
```
{% if object.primary_ip4 and object.cf.console_enabled and object.cf.console_mode == 'adhoc' %}Quick SSH{% endif %}
```

**Link URL:**
```
https://console.example.com/api/connect?hostname={{ object.primary_ip4.address.ip }}&protocol={{ object.cf.remote_protocol | default('ssh') }}{% if object.cf.remote_port %}&port={{ object.cf.remote_port }}{% endif %}
```

### Включение на устройстве

1. Откройте редактирование устройства в NetBox
2. Отметьте **Console Enabled**
3. Установите **Console Mode** в `addressbook` или `adhoc`
4. (Только для ad-hoc) При необходимости задайте **Remote Protocol** и **Remote Port**
5. Сохраните - на странице устройства появится соответствующая кнопка

Для массового включения сразу на нескольких устройствах используйте **bulk edit** в NetBox.

### Требования к ролям

| Режим | Минимальная роль | Описание |
|-------|------------------|----------|
| Подключения | operator | Подключение через запись Vault (учётные данные из Vault) |
| Ad-hoc | poweruser | Создание сессии напрямую к узлу |

## Синхронизация Подключений через Webhook

Автоматическая синхронизация устройств NetBox с Подключениями rustguac в Vault с помощью Event Rules и Webhooks. При создании или обновлении устройства соответствующая запись автоматически создаётся или обновляется в Vault.

### Фильтрация: управление тем, что синхронизируется

Используйте **conditions** (условия) в Event Rule, чтобы синхронизировать только нужные устройства. Фильтровать можно по любой комбинации критериев:

**По полю `console_enabled`** (рекомендуется):
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "custom_fields.console_enabled", "value": true}
  ]
}
```

**По тегу:**
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "tags.slug", "op": "contains", "value": "remote-console"}
  ]
}
```

**По площадке (site):**
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "site.slug", "value": "dc1"}
  ]
}
```

**По роли устройства:**
```json
{
  "and": [
    {"attr": "status.value", "value": "active"},
    {"attr": "role.slug", "value": "server"}
  ]
}
```

### Создание webhook: устройство создано или обновлено

1. **Создайте Event Rule** (**Operations > Event Rules**):
   - Name: `rustguac-sync-create`
   - Content Types: dcim > device
   - Events: Object created, Object updated
   - Conditions: ваш фильтр (см. выше)
   - Action type: Webhook

2. **Создайте Webhook**:
   - Name: `rustguac-sync-create`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}?move=true`
   - HTTP method: PUT
   - HTTP content type: `application/json`
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```
   - Шаблон тела (один протокол на устройство; шаблон для нескольких протоколов см. в разделе [Мультипротокольные записи](#multi-protocol-entries)):
     ```json
     {
       "type": "{{ data.custom_fields.remote_protocol | default('ssh') }}",
       "hostname": "{{ data.primary_ip4.address.split('/')[0] }}",
       "port": {{ data.custom_fields.remote_port | default(22) }},
       "display_name": "{{ data.name }} ({{ data.site.name }})",
       "prompt_credentials": true,
       "external_id": "netbox:device:{{ data.id }}"
     }
     ```

     **Важно:** поле типа записи называется `type`, а не `session_type` (соответствует формату хранения в Vault). Для hostname используется `.split('/')[0]`, чтобы отбросить префикс CIDR из IP-адреса NetBox (например, `10.0.0.1/24` → `10.0.0.1`). Избегайте фильтров `regex_replace` и `cut` - они отсутствуют в среде Jinja2 внутри NetBox.

     `PUT` создаёт запись при первом обращении и обновляет её в дальнейшем, сохраняя любые пароли или ключи, добавленные вручную в Vault (NetBox не хранит секреты и не отправляет их в webhook). Поле `external_id` содержит идентификатор устройства NetBox с префиксом, чтобы устройство и ВМ с одинаковым числовым id не конфликтовали; далее сопоставление идёт именно по нему, поэтому переименование устройства в NetBox переименует существующую запись, а не создаст дубликат рядом с «сиротой».

     Параметр `?move=true` важен, когда папка вычисляется из атрибутов устройства, например по одной папке на арендатора (tenant): `.../folders/shared/{{ data.tenant.slug }}/entries/{{ data.name | lower }}?move=true`. При смене tenant запись с нужным `external_id` находится в папке прежнего tenant и переносится в новую тем же серверным перемещением, что и на странице Подключений, сохраняя пароль, ключ и переменные учётных данных; затем применяется обновление. Записи с таким же именем устройства в других папках (например, `fw01` у двух разных арендаторов) никогда не затрагиваются. Перенос сохранённых учётных данных в папку с другой аудиторией требует права `folders.manage_access`, которое есть у API-ключа администратора; ключ с более узкой ролью получает на такой перенос `403`, и ничего не меняется. Полные правила и ответы описаны в [`PUT .../entries/:entry`](api.md#put-apiaddressbookfoldersscopefolderentriesentry-admin).

     При схеме «одна папка на арендатора» создавайте папку каждого арендатора заранее (см. [Настройка папки](#folder-setup)). Webhook запишет данные и в папку без настроек, но пока у неё нет списка `allowed_groups` или `allowed_users`, видеть её будут только администраторы.

     **Обновление со старого webhook на базе `POST`.** `POST` перезаписывает всю запись при каждом создании или обновлении, поэтому пароль, добавленный вручную к синхронизированной записи, пропадал при следующей синхронизации. Переведите и URL, и метод на приведённый выше шаблон. У записей, созданных старым webhook, ещё нет `external_id`; каждая получит его при следующем обновлении своего устройства, если всё ещё находится в той же папке и под тем же именем. Если устройство уже было перенесено или переименовано в NetBox, будет создана новая запись, а старую нужно удалить вручную.

     При первом появлении устройства rustguac просматривает все записи в scope для поиска его `external_id`, поэтому первая массовая синхронизация тысяч устройств может занять время. Обновления уже существующего устройства сканирования не требуют.

### Мультипротокольные записи

Одна запись может предоставлять несколько способов доступа к одному устройству - например, RDP, SSH и веб-интерфейс, каждый со своим портом и при необходимости своими учётными данными и [правилами доступа](roles-and-access-control.md#entry-and-protocol-access). Тела webhook не содержат правил, поэтому синхронизация никогда не изменяет правила доступа, настроенные в rustguac: при обновлении неуказанные правила сохраняются. `remote_protocol` остаётся основным протоколом (его открывает обычная ссылка Console), а `remote_port` - его портом. Добавьте опциональные пользовательские поля `remote_protocols` и `remote_ports` из таблицы выше и используйте следующий шаблон тела вместо приведённого выше:

```jinja
{%- set ip = data.primary_ip4.address.split('/')[0] -%}
{%- set primary = data.custom_fields.remote_protocol or 'ssh' -%}
{%- set ports = data.custom_fields.remote_ports or {} -%}
{%- set extra = data.custom_fields.remote_protocols or [] -%}
{%- macro proto(p, port) -%}
{"type": "{{ p }}"
{%- if p == 'web' %}, "url": "https://{{ ip }}{% if port %}:{{ port }}{% endif %}/"
{%- elif port %}, "port": {{ port }}{% endif %}}
{%- endmacro -%}
{
  "hostname": "{{ ip }}",
  "display_name": "{{ data.name }} ({{ data.site.name }})",
  "prompt_credentials": true,
  "external_id": "netbox:device:{{ data.id }}",
  "protocols": [
    {{ proto(primary, data.custom_fields.remote_port or ports.get(primary)) }}
    {%- for p in extra if p != primary %},
    {{ proto(p, ports.get(p)) }}
    {%- endfor %}
  ]
}
```

Для устройства с `remote_protocol: rdp`, `remote_protocols: [ssh, web]` и `remote_ports: {"ssh": 2222, "web": 8443}` шаблон сформирует:

```json
{
  "hostname": "10.0.0.9",
  "display_name": "fw01 (DC1)",
  "prompt_credentials": true,
  "external_id": "netbox:device:42",
  "protocols": [
    {"type": "rdp"},
    {"type": "ssh", "port": 2222},
    {"type": "web", "url": "https://10.0.0.9:8443/"}
  ]
}
```

- Поля узла (`hostname`, `display_name`, `prompt_credentials`, `external_id`) применяются ко всем протоколам. Протокол без явного порта использует стандартный порт своего типа (SSH 22, RDP 3389, VNC 5900); протокол `web` вместо порта получает URL.
- Устройство без новых полей формирует одиночный `{"type": "ssh"}` (или свой `remote_protocol`), который сохраняется точно так же, как при однопротокольном шаблоне, поэтому переключаться между шаблонами можно без изменения существующих записей.
- Пароли и ключи, сохранённые на записи, при каждой синхронизации сохраняются по каждому протоколу с сопоставлением по имени протокола, как и секреты уровня хоста.
- Тело запроса задаёт полный список протоколов: протокол, добавленный к синхронизируемой записи вручную в rustguac, будет удалён при следующей синхронизации устройства. Добавляйте его через NetBox (`remote_protocols`).
- Прежний однопротокольный шаблон продолжает работать без изменений - он эквивалентен списку `protocols` из одного элемента.
- Все экземпляры rustguac, разделяющие один Vault, должны быть обновлены до версии с поддержкой мультипротокольных записей до того, как какому-либо устройству будет добавлен второй протокол: более старые версии не смогут прочитать такую запись и пропустят её (см. [Миграция и обновление](migration.md)).

### Создание webhook: устройство удалено

1. **Создайте Event Rule**:
   - Name: `rustguac-sync-delete`
   - Content Types: dcim > device
   - Events: Object deleted
   - Action type: Webhook

2. **Создайте Webhook**:
   - Name: `rustguac-sync-delete`
   - URL: `https://console.example.com/api/addressbook/folders/shared/netbox-sync/entries/{{ data.name | lower }}`
   - HTTP method: DELETE
   - Additional headers:
     ```
     Authorization: Bearer <admin-api-key>
     ```

   Если webhook создания вычисляет папку динамически (например, `{{ data.tenant.slug }}`), используйте то же выражение и здесь. Каждое обновление уже перенесло запись в актуальную папку и под актуальным именем устройства, поэтому удаление найдёт её именно там.

### Настройка папки

Перед тем как webhook сможет создавать записи, создайте целевую папку через API:

```bash
curl -X POST https://console.example.com/api/addressbook/folders \
  -H "Authorization: Bearer <admin-api-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": "shared",
    "name": "netbox-sync",
    "allowed_groups": ["network-ops", "sysadmins"],
    "description": "Auto-synced from NetBox"
  }'
```

## Единый вход (Shared SSO)

И NetBox, и rustguac поддерживают аутентификацию через OIDC. При настройке одного и того же провайдера OIDC (Authentik, Keycloak, Okta и др.) пользователи проходят аутентификацию один раз и получают сессию в обоих приложениях. Нажатие на Custom Link в NetBox открывает rustguac, который распознаёт существующую SSO-сессию без повторного ввода пароля.

## Пример: полная настройка

1. Настройте OIDC в rustguac (см. [Интеграции > OIDC](integrations.md))
2. Настройте тот же OIDC-провайдер в NetBox
3. Создайте четыре пользовательских поля (`console_enabled`, `console_mode`, `remote_protocol`, `remote_port`), а также `remote_protocols` и `remote_ports` для мультипротокольных записей
4. Создайте две пользовательские ссылки Custom Links (зелёную Console и синюю Quick SSH)
5. На нужных устройствах включите `console_enabled` и выберите `console_mode`
6. Для режима `addressbook` убедитесь, что в Vault созданы соответствующие записи (вручную или через синхронизацию webhook)
7. Пользователи нажимают кнопку на странице устройства и сразу попадают в сессию
