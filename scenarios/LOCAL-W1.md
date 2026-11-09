# LOCAL-W1 — подбор пароля RDP и закрепление через локальную учётную запись

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

**Версия:** Teacher — эталон апробации. **Дата:** 5 ноября 2026 г.  
**Испытано:** Kali, Windows Server 2022 Standard, Wazuh Manager 4.14.9.  
**Результат:** подтверждены две корреляции Wazuh: 100404 и 100409.

> Все действия выполняются только на изолированном учебном стенде. Действующие пароли не записывать в отчёт. Стандартные декодеры Wazuh сохраняются, стандартные детектирующие правила исключаются из загрузки.

## 1. Цель работы

1. Провести сетевую разведку Windows Server, пять контролируемых неверных попыток RDP-аутентификации, затем успешный RDP-вход.
2. В Windows создать локальную учётную запись и добавить её в группу Administrators.
3. Исследовать Windows Security (4625, 4624, 4720, 4732) и поля Wazuh EventChannel.
4. Написать собственные правила для одиночных событий и две корреляции: **перебор → вход** и **создание пользователя → изменение привилегированной группы**.
5. Проверить полную положительную последовательность, затем живые оповещения в Wazuh Dashboard.

Сценарий показывает особенность SIEM: Wazuh получает локальные журналы ОС, включая действия после входа, которые не обязан видеть сетевой IDS/IPS.

## 2. Стенд

| ВМ | Роль | IP / ОС |
|---|---|---|
| lab-5-attack | Атакующий | 192.168.50.10 / Kali |
| lab-5-router | Маршрутизатор | Соединяет 192.168.50.0/24 и 192.168.60.0/24 |
| lab-5-windows-ep | Windows Endpoint | 192.168.60.20 / Windows Server 2022 Standard, hostname WIN-0V56SCTF1I8 |
| lab-5-wazuh-server | SIEM | 192.168.60.30 / Wazuh 4.14.9 |

Путь журнала: **Windows Security → Wazuh Agent → Wazuh Manager → alerts.json → Dashboard**.

## 3. Подключение агента и подготовка источника Security

### 3.1 Агент Windows

**Windows Endpoint — PowerShell от администратора:**

~~~powershell
notepad 'C:\Program Files (x86)\ossec-agent\ossec.conf'
~~~

В существующем разделе client/server указать адрес менеджера и TCP-порт (не заменять весь ossec.conf):

~~~xml
<client>
  <server>
    <address>192.168.60.30</address>
    <port>1514</port>
    <protocol>tcp</protocol>
  </server>
</client>
~~~

**Рисунок 01 — адрес менеджера в конфигурации Wazuh Agent.**

![Подключение Wazuh Agent](../images/LOCAL-W1/01-windows-agent-manager.png)

Для Windows Security в разделе ossec_config требуется:

~~~xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
~~~

На апробированной ВМ блок уже существовал; остальные источники Application/System оставлены.

**Рисунок 02 — источник Security EventChannel.**

![Security EventChannel](../images/LOCAL-W1/02-windows-security-source.png)

~~~powershell
Restart-Service -Name wazuh
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 50 |
    Select-String 'Security|Connected|ERROR|WARNING'
~~~

Фактически Wazuh Agent сообщил об анализе Security и соединении с 192.168.60.30:1514/tcp.

### 3.2 Включение нужных подкатегорий аудита

**Windows Endpoint — PowerShell (Administrator):**

~~~powershell
# Logon, User Account Management, Security Group Management.
# GUID не зависит от языка интерфейса Windows.
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /get /category:*
~~~

**Рисунок 03 — успешное изменение политик аудита.**

![Аудит Windows](../images/LOCAL-W1/03-windows-audit-policy.png)

**Wazuh Manager:**

~~~bash
sudo /var/ossec/bin/agent_control -l
~~~

В реальном стенде агент ID 001 / WIN-0V56SCTF1I8 имел состояние Active.

**Рисунок 04 — соединение и сбор Security в журнале агента.**

![Журнал Wazuh Agent](../images/LOCAL-W1/04-windows-agent-connected.png)

### 3.3 Добавление базовых декодеров и родительского правила Security EventChannel

**Wazuh Manager.** Это обязательная инфраструктурная настройка. После исключения стандартных Windows-правил, в частности 0575-win-base_rules.xml и 0580-win-security_rules.xml, необходимо сохранить стандартные **декодеры**, а для собственных правил создать родителя 100420.

Проверить существующую конфигурацию:

~~~bash
sudo sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf |
    grep -E 'decoder_dir|rule_dir|0575-win-base|0580-win-security'
~~~

Если строки decoder_dir отсутствуют, добавить их **идемпотентными командами**:

~~~bash
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.before-local-w1a.bak

sudo grep -qF '<decoder_dir>ruleset/decoders</decoder_dir>' /var/ossec/etc/ossec.conf ||
  sudo sed -i '/<ruleset>/a\    <decoder_dir>ruleset/decoders</decoder_dir>' /var/ossec/etc/ossec.conf

sudo grep -qF '<decoder_dir>etc/decoders</decoder_dir>' /var/ossec/etc/ossec.conf ||
  sudo sed -i '/<\/ruleset>/i\    <decoder_dir>etc/decoders</decoder_dir>' /var/ossec/etc/ossec.conf
~~~

Важно сохранить также загрузку etc/rules и системный инфраструктурный файл 0010-rules_config.xml. Настроенный на данном стенде перечень исключений штатных *детектирующих* правил не удалять. Стандартный windows_eventchannel — готовый декодер; писать собственный XML-декодер для Security не требуется.

**Создать базовое правило** (один раз, если ID 100420 ещё не используется):

~~~bash
sudo tee /var/ossec/etc/rules/local-w1a-eventchannel-base.xml >/dev/null <<'EOF'
<group name="local_w1a_base,">
  <rule id="100420" level="0">
    <category>ossec</category>
    <description>LOCAL-W1: EventChannel parent classification</description>
  </rule>
</group>
EOF
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
~~~

Это родитель без оповещения (level 0). Категория ossec шире Security, поэтому каждое дочернее правило отдельно проверяет win.system.channel и Event ID. Имя файла должно соответствовать порядку загрузки правил текущего менеджера.

В живом потоке decoder.name=windows_eventchannel; при ручном вводе JSON в wazuh-logtest имя декодера может быть json. Это два разных пути подачи одного формата полей.

## 4. Подготовка RDP и первый эксперимент

### 4.1 Включить RDP

**Windows Endpoint — PowerShell (Administrator):**

~~~powershell
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
Set-Service -Name TermService -StartupType Automatic
Start-Service -Name TermService
Get-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen
~~~

**Рисунок 05 — TermService Running и открытый локальный TCP 3389.**

![Доступность RDP](../images/LOCAL-W1/05-rdp-enabled.png)

### 4.2 Разведка

**Kali:**

~~~bash
sudo nmap -Pn -sT -sV -p 3389 --reason 192.168.60.20
~~~

Выявлен 3389/tcp open, ms-wbt-server (Microsoft Terminal Services).

**Рисунок 06 — обнаружен RDP-сервис.**

![Nmap RDP](../images/LOCAL-W1/06-nmap-rdp.png)

**Windows Endpoint:**

~~~powershell
net accounts
~~~

Порог блокировки в опыте был равен 10 попыткам. Для безопасной проверки выбрано **пять**, не изменяя политику.

**Рисунок 07 — порог блокировки учётной записи.**

![Порог блокировки](../images/LOCAL-W1/07-account-lockout.png)

### 4.3 Неудачные попытки, вход и локальное действие

**Kali — ровно пять попыток с заведомо ошибочным учебным паролем:**

~~~bash
for i in 1 2 3 4 5; do
  echo "RDP failed attempt $i"
  xfreerdp3 /v:192.168.60.20 /u:Administrator /d:WIN-0V56SCTF1I8 \
    /p:Lab5Wrong001 /cert:ignore +auth-only 2>&1 |
    grep -E 'ERRCONNECT_LOGON_FAILURE|ACCOUNT_LOCKED_OUT|Authentication only'
done
~~~

Lab5Wrong001 — демонстрационное **неверное** значение, не пароль реальной учётной записи. Если порог блокировки пять или менее — уменьшить число попыток и согласовать порог правила с преподавателем.

**Kali — успешный RDP-вход; действующий пароль вводится в интерактивном запросе, без его записи в команду:**

~~~bash
xfreerdp3 /v:192.168.60.20 /u:Administrator /d:WIN-0V56SCTF1I8 /cert:ignore
~~~

**Windows Endpoint — PowerShell, открытый внутри RDP:**

~~~powershell
$name = 'lab5_w1'
if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) {
    throw "Учётная запись уже существует: $name"
}
$password = Read-Host "Пароль для $name" -AsSecureString
New-LocalUser -Name $name -Password $password -Description 'LOCAL-W1 training account'
Add-LocalGroupMember -Group 'Administrators' -Member $name
Get-LocalUser -Name $name
Get-LocalGroupMember -Group 'Administrators' |
    Where-Object { $_.Name -like "*\$name" }
~~~

**Рисунок 08 — создание пользователя в первоначальном эксперименте.**

![Создана учётная запись](../images/LOCAL-W1/08-initial-account-created.png)

**Рисунок 09 — локальный пользователь присутствует в Administrators.**

![Проверка Administrators](../images/LOCAL-W1/09-initial-admin-membership.png)

## 5. Исходные события Windows Security

**Windows Endpoint — PowerShell:**

~~~powershell
$since = (Get-Date).AddHours(-1)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625,4624,4720,4732
    StartTime = $since
} -ErrorAction SilentlyContinue |
    Group-Object Id |
    Sort-Object Name |
    Select-Object Name,Count
~~~

**Рисунок 10 — события Security, полученные до разработки правил.**

![Наличие событий](../images/LOCAL-W1/10-windows-security-event-ids.png)

| Event ID | Значение | Важные поля Wazuh |
|---|---|---|
| 4625 | Неудачная сетевая аутентификация, в опыте LogonType=3 | win.eventdata.logonType, ipAddress, targetUserName |
| 4624 | Успешный RDP-вход, LogonType=10 | ipAddress, targetUserName, targetLogonId |
| 4720 | Создан локальный пользователь | targetUserName, targetSid, subjectUserName, subjectLogonId |
| 4732 | Участник добавлен в локальную группу | memberSid, targetSid, targetUserName, subjectLogonId |

Признак группы Administrators — **S-1-5-32-544**, группы Users — **S-1-5-32-545**. SID надёжнее локализованного имени.

## 6. Проверка декодирования

**Wazuh Manager:**

~~~bash
sudo /var/ossec/bin/wazuh-logtest
~~~

Подаём по одной реальной JSON-строке, анализируем Phase 2 — decoder.name и набор полей. Phase 2 означает **декодирование**, а не срабатывание правила; Phase 3 — результат движка правил.

**Рисунок 11 — Phase 2 с полями 4625/4624 в режиме ручного JSON-теста.**

![Logtest аутентификации](../images/LOCAL-W1/11-logtest-auth-phase2.png)

**Рисунок 12 — Phase 2 события 4732, включая memberSid, targetSid и subjectLogonId.**

![Logtest группы](../images/LOCAL-W1/12-logtest-group-phase2.png)

Для проверки корреляции локальных действий использовалась следующая пара:

~~~bash
sudo /var/ossec/bin/wazuh-logtest <<'EOF'
{"win":{"system":{"eventID":"4720","channel":"Security","computer":"WIN-0V56SCTF1I8"},"eventdata":{"targetUserName":"lab5_w1","targetSid":"S-1-5-21-3703266684-1342476078-3096925004-1001","subjectUserName":"Administrator","subjectLogonId":"0x1a5dce"}}}
{"win":{"system":{"eventID":"4732","channel":"Security","computer":"WIN-0V56SCTF1I8"},"eventdata":{"memberSid":"S-1-5-21-3703266684-1342476078-3096925004-1001","targetUserName":"Administrators","targetSid":"S-1-5-32-544","subjectUserName":"Administrator","subjectLogonId":"0x1a5dce"}}}
EOF
~~~

В раннем позитивном тесте перед добавлением базового родителя 100420 были получены 100405/level 8 и 100409/level 13. После введения 100420 конечное подтверждение дано уже **живыми** событиями, см. раздел 9. Не приписывать ручному JSON Logtest декодер windows_eventchannel: в нём фиксировался json.

## 7. Разработка правил (готовые правила)

| ID | Условие | Level | MITRE |
|---|---|---:|---|
| 100401 | Security 4625, LogonType 3, внешний IP | 5 | T1110.001 |
| 100402 | Пять неудач с одного IP для одного имени за 120 с | 10 | T1110.001 |
| 100403 | Security 4624, LogonType 10 (RDP) | 6 | T1078 |
| 100404 | Успешный RDP после перебора, тот же IP/логин, до 300 с | 12 | T1110.001, T1078 |
| 100405 | Security 4720, создан локальный SID | 8 | T1136.001 |
| 100406 | Security 4732, целевая группа Administrators по SID | 10 | T1098 |
| 100409 | После 100405 — 100406 с тем же subjectLogonId за 300 с | 13 | T1136.001, T1098 |

**Wazuh Manager — правила одиночных событий и первой корреляции:**

~~~bash
sudo tee /var/ossec/etc/rules/local-w1a.xml >/dev/null <<'EOF'
<group name="local_w1a,">

  <rule id="100401" level="5">
    <if_sid>100420</if_sid>
    <field name="win.system.channel" type="pcre2">^Security$</field>
    <field name="win.system.eventID" type="pcre2">^4625$</field>
    <field name="win.eventdata.logonType" type="pcre2">^3$</field>
    <field name="win.eventdata.ipAddress" type="pcre2">^(?!-|127\.0\.0\.1$).+</field>
    <description>LOCAL-W1: Network password failure from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <rule id="100402" level="10" frequency="5" timeframe="120">
    <if_matched_sid>100401</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>LOCAL-W1: Password brute force detected</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <rule id="100403" level="6">
    <if_sid>100420</if_sid>
    <field name="win.system.channel" type="pcre2">^Security$</field>
    <field name="win.system.eventID" type="pcre2">^4624$</field>
    <field name="win.eventdata.logonType" type="pcre2">^10$</field>
    <description>LOCAL-W1: Successful RDP login from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1078</id></mitre>
  </rule>

  <rule id="100404" level="12" frequency="2" timeframe="300">
    <if_matched_sid>100402</if_matched_sid>
    <if_sid>100403</if_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>LOCAL-W1: Successful RDP login after password brute force</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
  </rule>

  <rule id="100405" level="8">
    <if_sid>100420</if_sid>
    <field name="win.system.channel" type="pcre2">^Security$</field>
    <field name="win.system.eventID" type="pcre2">^4720$</field>
    <field name="win.eventdata.targetSid" type="pcre2">^S-1-5-21-</field>
    <description>LOCAL-W1: Local user account created - $(win.eventdata.targetUserName)</description>
    <mitre><id>T1136.001</id></mitre>
  </rule>

  <rule id="100406" level="10">
    <if_sid>100420</if_sid>
    <field name="win.system.channel" type="pcre2">^Security$</field>
    <field name="win.system.eventID" type="pcre2">^4732$</field>
    <field name="win.eventdata.targetSid" type="pcre2">^S-1-5-32-544$</field>
    <description>LOCAL-W1: Member added to local Administrators group</description>
    <mitre><id>T1098</id></mitre>
  </rule>

</group>
EOF
~~~

**Wazuh Manager — вторая корреляция:**

~~~bash
sudo tee /var/ossec/etc/rules/zz-local-w1a-stage2.xml >/dev/null <<'EOF'
<group name="local_w1a,">
  <rule id="100409" level="13" frequency="2" timeframe="300">
    <if_matched_sid>100405</if_matched_sid>
    <if_sid>100406</if_sid>
    <same_field>win.eventdata.subjectLogonId</same_field>
    <description>LOCAL-W1: Local account creation followed by Administrators group modification in the same logon session</description>
    <mitre><id>T1136.001</id><id>T1098</id></mitre>
  </rule>
</group>
EOF

sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
~~~

**Предел точности:** 100409 сопоставляет subjectLogonId инициатора двух операций, но не сравнивает targetSid нового пользователя из 4720 с memberSid в 4732. Для строгой атрибуции необходимо дополнительно проверять SID целевой учётной записи.

## 8. Положительный тест полной последовательности

**Положительный тест:** пять 4625 с одним IP/логином в пределах 120 секунд → 100402; затем 4624 (RDP, тот же IP/логин) в пределах 300 секунд → 100404; затем 4720 и 4732 в одну локальную Logon Session → 100409.

В положительном Logtest подтверждались срабатывания 100405 (Level 8) и 100409 (Level 13); живые события повторной атаки приведены в разделе 9.

## 9. Повторная атака на живом стенде

Итоговый опыт: 5 ноября 2026 г., около **02:52 по времени Kali (UTC+3)**. Повторена та же последовательность, но создано новое имя **lab5_w1_rdp**. Для следующего опыта не создавать повторно существующий аккаунт — использовать заранее согласованный снимок или новое уникальное учебное имя.

**Рисунок 13 — пять отказов FreeRDP ERRCONNECT_LOGON_FAILURE.**

![Неправильные RDP-пароли](../images/LOCAL-W1/13-rdp-five-failures.png)

**Рисунок 14 — открытый RDP-сеанс Administrator, quser показывает rdp-tcp#0.**

![PowerShell в RDP-сеансе](../images/LOCAL-W1/14-rdp-admin-session.png)

**Windows Endpoint — PowerShell именно внутри RDP:**

~~~powershell
$name = 'lab5_w1_rdp'
if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) {
    throw "Учётная запись уже существует: $name"
}
$password = Read-Host "Enter password for $name" -AsSecureString
New-LocalUser -Name $name -Password $password -Description 'LOCAL-W1 RDP training account'
Add-LocalGroupMember -Group 'Administrators' -Member $name
Get-LocalUser -Name $name
Get-LocalGroupMember -Group 'Administrators' |
    Where-Object { $_.Name -like "*\$name" }
~~~

**Рисунок 15 — успешное создание lab5_w1_rdp.**

![Новый локальный пользователь](../images/LOCAL-W1/15-rdp-user-created.png)

**Рисунок 16 — команда добавления в Administrators.**

![Изменение Administrators](../images/LOCAL-W1/16-rdp-admin-added.png)

**Рисунок 17 — проверка членства и SID учётной записи.**

![Проверка результата на Windows](../images/LOCAL-W1/17-rdp-user-verified.png)

**Wazuh Manager — выбрать актуальные записи из alerts.json:**

~~~bash
sudo jq -r '
  select(.timestamp >= "2026-11-04T23:51:00")
  | select(.rule.id | test("^10040[1-9]$"))
  | [
      .timestamp,
      .rule.id,
      (.data.win.system.eventID // "-"),
      (.data.win.eventdata.targetUserName // "-"),
      (.data.win.eventdata.subjectUserName // "-"),
      (.data.win.eventdata.targetLogonId // "-"),
      (.data.win.eventdata.subjectLogonId // "-")
    ] | @tsv
' /var/ossec/logs/alerts/alerts.json
~~~

| Время UTC, 04.11.2026 | Rule ID | Event ID | Что подтверждено |
|---|---|---|---|
| 23:52:09.591–23:52:09.711 | 100401 × 4, 100402 × 1 | 4625 | 5 неудачных попыток Administrator |
| 23:52:21.725 | 100404 | 4624 | Успешный RDP после подбора |
| 23:52:44.961 | 100405 | 4720 | Создан lab5_w1_rdp |
| 23:52:54.220 | 100409 | 4732 | Изменена группа Administrators |

**Рисунок 18 — действительные строки alerts.json, отображённые по времени.**

![Хронология алертов](../images/LOCAL-W1/18-alerts-timeline.png)

**Kali → Wazuh Dashboard → Threat Hunting → Events.** Вывести колонки timestamp, agent.name, rule.description, rule.level, rule.id. Различать события последнего прогона (около 02:52) и более раннего опыта около 02:46.

**Рисунок 19 — живые 100401, 100402, 100404, 100405 и 100409.**

![Dashboard с результатами](../images/LOCAL-W1/19-dashboard-events.png)

**Рисунок 20 — поля финального события: agent.name, memberSid, targetSid, subjectLogonId=0x1a5dce.**

![Поля 100409](../images/LOCAL-W1/20-dashboard-final-fields.png)

**Рисунок 21 — оповещение 100409, level 13, MITRE T1136.001/T1098.**

![Описание 100409](../images/LOCAL-W1/21-dashboard-final-rule.png)

Отдельные 100403 и 100406 могут не показываться для той же записи 4624/4732: их дочерние корреляции 100404/100409 занимают место итогового алерта.

### 9.1 Ограничение атрибуции

У реального 4624 **targetLogonId=0x4af6bb**, а у 4720 и 4732 **subjectLogonId=0x1a5dce**. Утверждать, что они относятся к одной и той же *новой* Windows Logon Session, нельзя — несмотря на выполнение команд в окне RDP PowerShell. Надёжный вывод: подтверждены две составные корреляции и последовательность событий на одном стенде, а не строгая сквозная причинная связь всех этапов.

## 10. Результат и критерии зачёта

| Проверяемый пункт | Результат |
|---|---|
| Security собирается Windows Agent | Да, подтверждено живым событием |
| События 4625/4624/4720/4732 | Да |
| Собственные правила при отключённых штатных детектирующих | Да: 100401–100406, 100409; родитель 100420 |
| Корреляция парольного перебора и RDP | Да: 100404, level 12 |
| Корреляция локального пользователя и группы | Да: 100409, level 13 |
| Alert в Dashboard | Да |
| Строгая единая корреляция всех действий в одном RDP Logon ID | Нет, не доказана |

**Студент получает зачёт, если** самостоятельно подключил Security, исследовал поля, написал одиночные и две корреляционные проверки, проверил полную положительную последовательность, воспроизвёл события на реальной Windows и объяснил пределы корреляции.

## 11. Завершение и типичные ошибки

- Для нового опыта использовать согласованный снимок или новое уникальное имя. Не удалять чужие аккаунты.
- Не исключать стандартные декодеры вместе со стандартными детектирующими правилами.
- Не располагать инфраструктурное правило 100420 в слишком рано загружающемся файле 00-..., иначе возможен Warning 7611.
- Проверять wazuh-analysisd -t до перезапуска менеджера.
- Не путать LogonType=3 отказа NLA и LogonType=10 успешного RDP, а также время Kali UTC+3 и Wazuh UTC.
- Не считать Phase 2/Phase 3 wazuh-logtest доказательством доставки в Dashboard.
- Не заявлять сопоставление memberSid с targetSid или RDP Logon ID с локальным Logon ID, если правило их не проверяет.

## 12. Источники

- [Wazuh: ruleset, decoder_dir, rule_exclude](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/ruleset.html)
- [Wazuh: синтаксис правил XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh: Windows eventchannel](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
- [Microsoft: auditpol /set](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set)
- [Microsoft: GUID подкатегорий аудита](https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants)



---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)
