# LOCAL-W2 — RDP-перебор и закрепление через запланированную задачу Windows

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

**Преподавательская версия.** Редакция 06.11.2026. Учебный автономный стенд Wazuh SIEM. Фактические подтверждения — приложенные скриншоты прогона 06.11.2026. Все действия проводятся только на изолированном стенде.

> **Проверяемый результат:** в Dashboard должны отображаться обнаружение перебора, подозрительный RDP-вход и итоговое событие создания задачи. Приложенный контрольный снимок относится к варианту с учебным именем задачи; универсальное правило без ограничения имени требует отдельного подтверждения.

## 1. Цель

На Windows Endpoint подключить источники Security и TaskScheduler, получить события сетевой аутентификации и создания задачи, исследовать декодирование `windows_eventchannel`, создать собственные детекторы и две последовательные корреляции. После первого исследовательского прогона выполнить **один положительный тест всей цепочки** и повторную атаку для реальных оповещений.

Сценарий: Nmap → пять неверных RDP-аутентификаций → успешный RDP-вход `Administrator` → регистрация запланированной задачи. MITRE: `T1110.001`, `T1078`, `T1053.005`.

## 2. Стенд

| Машина | Роль | Адрес |
|---|---|---|
| `lab-5-attack` / Kali | источник сетевых действий | `192.168.50.10` |
| `lab-5-router` | маршрутизатор изолированных сегментов | `192.168.50.1` / `192.168.60.1` |
| `lab-5-windows-ep` | Windows Endpoint, RDP, Task Scheduler, Wazuh Agent | `192.168.60.20` |
| `lab-5-wazuh-server` | Wazuh Manager, Indexer, Dashboard | `192.168.60.30` |

Из сетевого трафика нельзя узнать факт создания локальной задачи: цепочку собирает SIEM из журналов Windows Endpoint.

## 3. Агент Windows и источники

На Windows Endpoint открыть `C:\Program Files (x86)\ossec-agent\ossec.conf`, исправить существующий адрес менеджера на `192.168.60.30` и добавить источники без дубликатов:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-TaskScheduler/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Перезапуск агента в PowerShell администратора:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

Для Security необходим аудит входов и управления задачами; проверить действующую политику:

```powershell
auditpol /get /category:*
wevtutil gl Microsoft-Windows-TaskScheduler/Operational
```

При необходимости активировать журнал планировщика:

```powershell
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
```

В Windows Security для события `4698` должен быть разрешён соответствующий аудит создания задач. Не утверждать, что его источник настроен, только по наличию `106` в Operational.

**Рисунок 01 — настройка Windows Agent.**

![Конфигурация Windows Agent](../images/LOCAL-W2/01-agent.png)

**Рисунок 02 — проверка политики аудита.**

![Аудит Windows](../images/LOCAL-W2/02-audit.png)

## 4. Первый эксперимент

### 4.1 Разведка — Kali

```bash
nmap -Pn -sT -sV -p 3389 --reason 192.168.60.20
```

**Рисунок 03 — обнаружение RDP 3389/tcp.**

![Nmap RDP](../images/LOCAL-W2/03-nmap.png)

### 4.2 Неудачные попытки — Kali

Для лабораторной использовать только заведомо неверное значение пароля и заранее проверить порог блокировки Administrator. Пример с FreeRDP 3 (пароль подставить из безопасного учебного набора неверных значений):

```bash
for i in {1..5}; do
  xfreerdp3 /v:192.168.60.20 /u:Administrator \
    '/p:Lab5WrongPassword' /sec:nla /cert:ignore /auth-only || true
done
```

Если ограничение неудачных попыток меньше пяти — согласовать изменение порога эксперимента, не блокировать рабочие аккаунты. Результат проверки Windows Security важнее клиентских ошибок FreeRDP.

**Рисунок 04 — неудачные RDP-попытки.**

![Неудачная RDP-аутентификация](../images/LOCAL-W2/04-rdp-fail.png)

### 4.3 Успешный вход — Kali

```bash
xfreerdp3 /v:192.168.60.20 /u:Administrator \
  /sec:nla /cert:ignore /dynamic-resolution
```

Действующий учебный пароль ввести интерактивно. Успешный RDP-вход в журнале Security имеет `4624` и `LogonType=10`. Неудачная NLA-аутентификация в данном прогоне зафиксирована как `4625` с `LogonType=3`; это **наблюдение**, а не универсальное свойство всех RDP-клиентов.

**Рисунок 05 — успешный RDP-сеанс.**

![RDP подключение](../images/LOCAL-W2/05-rdp-success.png)

### 4.4 Создание учебной задачи — Windows Endpoint

В открытом RDP-сеансе PowerShell администратора:

```powershell
$task = 'Lab5_W2_Persistence'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Force
Get-ScheduledTask -TaskName $task
```

Имя — только учебный пример для повторяемости атаки. **Правило обнаружения должно работать и с любым другим именем**. Команда регистрирует задачу; создание задачи — не то же самое, что запуск процесса по ней.

**Рисунок 06 — регистрация задачи Windows.**

![Создание запланированной задачи](../images/LOCAL-W2/06-task.png)

## 5. Реальные Windows-события

На Windows Endpoint:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624,4698; StartTime=(Get-Date).AddMinutes(-30)} |
  Select-Object TimeCreated,Id,Message | Format-List

Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106; StartTime=(Get-Date).AddMinutes(-30)} |
  Select-Object TimeCreated,Id,Message | Format-List
```

Проверить поля после нормализации Wazuh:

| Event ID | Назначение | Поля для исследования |
|---|---|---|
| `4625` | отказ сетевой аутентификации | `targetUserName`, `ipAddress`, `logonType` |
| `4624` | успешный RDP-вход | `targetUserName`, `ipAddress`, `logonType` |
| `4698` | создание задачи (Security) | `taskName`, сведения об инициаторе |
| `106` | регистрация задачи (TaskScheduler) | `taskName`, канал/провайдер |

**Рисунок 07 — регистрация 4698 и 106 в alerts.json.**

![События создания задачи](../images/LOCAL-W2/07-task-events.png)

**Рисунок 08 — подтверждение 4624 и IP.**

![Событие успешного RDP](../images/LOCAL-W2/08-success-event.png)

## 6. Декодер и базовые инфраструктурные правила

**Wazuh Manager.** Стандартный декодер `windows_eventchannel` сохраняется даже при отключённом штатном наборе детектирующих правил. Для исследования использовать `sudo /var/ossec/bin/wazuh-logtest`, подавая реальные EventChannel JSON-события из своего стенда по одному на строку. Phase 2 показывает фактическое имя и поля; Phase 3 — итоговые правила.

На апробированном стенде применялась базовая классификация каналов (не детектирующие правила):

```xml
<group name="local_windows_base,windows,">
  <rule id="100420" level="0">
    <category>ossec</category>
    <decoded_as>windows_eventchannel</decoded_as>
    <field name="win.system.providerName" type="pcre2">.+</field>
    <description>LOCAL-WINDOWS: EventChannel base</description>
  </rule>
  <rule id="100421" level="0">
    <if_sid>100420</if_sid>
    <field name="win.system.channel">^Security$</field>
    <description>LOCAL-WINDOWS: Security channel</description>
  </rule>
  <rule id="100422" level="0">
    <if_sid>100420</if_sid>
    <field name="win.system.channel">^Microsoft-Windows-TaskScheduler/Operational$</field>
    <description>LOCAL-WINDOWS: Task Scheduler channel</description>
  </rule>
</group>
```

При создании: `sudo tee /var/ossec/etc/rules/local-security-eventchannel-base.xml >/dev/null <<'EOF'` → XML → строка `EOF`. После записи проверить `sudo /var/ossec/bin/wazuh-analysisd -t`. Тег `category` и порядок загрузки файлов необходимо сохранить совместимыми с текущим набором infrastructure rules.

**Рисунок 09 — инфраструктурное правило EventChannel.**

![Базовая классификация](../images/LOCAL-W2/09-base-rules.png)

## 7. Набор правил обнаружения и подсказки

Для LOCAL-W2 нужны семь основных правил (не считая `100420–100422`):

| ID | Level апробации | Назначение | Подсказка | MITRE |
|---|---:|---|---|---|
| `100430` | 6 | Security `4698` | текущее создание задачи, без проверки конкретного `taskName` | T1053.005 |
| `100431` | 4 | TaskScheduler `106` | отдельная регистрация задачи | T1053.005 |
| `100432` | 5 | Security `4625` для Administrator | проверить `targetUserName`, реальный `logonType=3` | T1110.001 |
| `100433` | 10 | 5 отказов с одного IP за 120 с | `frequency`, `timeframe`, `same_field` | T1110.001 |
| `100434` | 6 | Security `4624`, успешный RDP | `LogonType=10`, пользователь, IP | T1078 |
| `100435` | 11 | вход после перебора | текущий `100434` + история `100433`, сопоставление IP | T1110.001, T1078 |
| `100436` | 13 | задача после подозрительного входа | текущее `100430` + история `100435`, окно 300 с | T1053.005 |

Ниже — ключевые фрагменты исходного, **фактически апробированного** набора:

```xml
<rule id="100433" level="10" frequency="5" timeframe="120">
  <if_matched_sid>100432</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>LOCAL-W2: RDP password brute force detected</description>
  <mitre><id>T1110.001</id></mitre>
</rule>

<rule id="100435" level="11" frequency="2" timeframe="300">
  <if_sid>100434</if_sid>
  <if_matched_sid>100433</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>LOCAL-W2: Successful RDP login after brute force</description>
  <mitre><id>T1110.001</id><id>T1078</id></mitre>
</rule>

<rule id="100436" level="13" frequency="2" timeframe="300">
  <if_sid>100430</if_sid>
  <if_matched_sid>100435</if_matched_sid>
  <description>LOCAL-W2: RDP brute force followed by login and scheduled task persistence</description>
  <mitre><id>T1053.005</id></mitre>
</rule>
```

Правила `100430–100432`, `100434` основаны на Event ID и полях из таблицы. Их XML приведён в приложении ниже.

Финальный образец рассчитан на любое имя задачи. Его работа после удаления ограничения имени и фактический порог исторической корреляции должны быть проверены в Logtest и при повторной атаке. Результаты контрольных снимков не заменяют эту проверку.

**Рисунок 10 — исходный XML детекторов LOCAL-W2.**

![Правила W2](../images/LOCAL-W2/10-rules.png)

## 8. Один положительный тест полной последовательности

В одном **новом** запуске `wazuh-logtest` передать собственные реальные события по порядку:

1. Пять событий `4625` с одного IP и пользователя, в пределах 120 секунд.
2. `4624` с `LogonType=10`, тем же IP.
3. `4698` о создании произвольной задачи в пределах 300 секунд после подозрительного входа.

При необходимости отдельно показать `106` как вспомогательное событие регистрации. Зафиксировать Phase 2/3 каждого шага; цель — итоговый `100436`. Не использовать для этого теста старую историю предшествующих запусков. **Такой обобщённый тест без фильтра имени в приложенных данных не подтверждён.**

## 9. Повторный эксперимент и Dashboard

После `sudo /var/ossec/bin/wazuh-analysisd -t` и `sudo systemctl restart wazuh-manager` повторить три стадии атаки на подготовленном учебном состоянии. Для чистого повторения задачи использовать согласованный снимок или новое учебное имя, не удалять чужие задачи.

**Wazuh Manager:**

```bash
sudo jq -c '
  select(.rule.id | test("^10043[0-6]$")) |
  {timestamp, agent: .agent.name, rule_id: .rule.id,
   description: .rule.description, event_id: .data.win.system.eventID,
   ip: .data.win.eventdata.ipAddress,
   task_name: .data.win.eventdata.taskName}
' /var/ossec/logs/alerts/alerts.json | tail -n 25
```

В Dashboard: Threat Hunting → Events, время второго прогона, `agent.name`, `rule.id`, `rule.level`, `rule.description`, `full_log`.

**Рисунок 11 — наблюдавшиеся корреляционные события.**

![События корреляции](../images/LOCAL-W2/11-alerts.png)

**Рисунок 12 — исходный Dashboard с `100436`, Level 13.**

![Dashboard LOCAL-W2](../images/LOCAL-W2/12-dashboard.png)

## 10. Результаты, ограничения и зачёт

| Критерий | Исходная апробация |
|---|---|
| События `4698`/`106` после создания задачи | Подтверждено на скриншотах |
| Отказы `4625` и их агрегация `100433` | Подтверждено |
| Успешный RDP `4624` и `100435` | Подтверждено |
| Итоговое `100436`, Level 13 в Dashboard | Подтверждено **для исходного правила с именем задачи** |
| Универсальное обнаружение любого `taskName` | **Не проверено** |
| Новый положительный Logtest после переработки XML | **Не проверено** |

По этим данным нельзя строго утверждать, что задача была создана тем же интерактивным пользователем, который вошёл по RDP: правила связывали прежде всего временные события на одном стенде. Для более точной атрибуции нужны реальные доступные поля инициатора и идентификатора сеанса.

**Зачёт студенту:** собственный набор из семи правил, корректная Phase 2, один положительный Logtest полной цепочки, повторная реальная атака и итоговое событие Dashboard; объяснение ограничений атрибуции и `frequency`.

## 11. Типичные ошибки и вопросы

- `4625` с `LogonType=3` при NLA не следует автоматически считать исключением: изучите собственный журнал.
- У событий задачи отсутствует `ipAddress` удалённого RDP: `same_field` с ним не всегда применим к локальной стадии.
- `if_matched_sid` — историческое условие, `if_sid` — родитель текущего события; это **не сравнение одноимённых полей** двух правил.
- `frequency` и история требуют фактической проверки, а один Event ID `106` не доказывает запуск задачи.
- Загрузка XML (`analysisd -t`) не доказывает появление события в Dashboard.


## 12. Дополнение: оригинальные правила одиночных событий

```xml
<group name="local_w2,windows,">
  <rule id="100430" level="6">
    <if_sid>100421</if_sid>
    <field name="win.system.eventID">^4698$</field>
    <description>LOCAL-W2: Scheduled task created</description>
    <mitre><id>T1053.005</id></mitre>
  </rule>
  <rule id="100431" level="4">
    <if_sid>100422</if_sid>
    <field name="win.system.eventID">^106$</field>
    <description>LOCAL-W2: Task Scheduler registration</description>
    <mitre><id>T1053.005</id></mitre>
  </rule>
  <rule id="100432" level="5">
    <if_sid>100421</if_sid>
    <field name="win.system.eventID">^4625$</field>
    <field name="win.eventdata.targetUserName">^Administrator$</field>
    <field name="win.eventdata.logonType">^3$</field>
    <description>LOCAL-W2: RDP authentication failed</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
  <rule id="100434" level="6">
    <if_sid>100421</if_sid>
    <field name="win.system.eventID">^4624$</field>
    <field name="win.eventdata.targetUserName">^Administrator$</field>
    <field name="win.eventdata.logonType">^10$</field>
    <description>LOCAL-W2: Administrator RDP login successful</description>
    <mitre><id>T1078</id></mitre>
  </rule>
</group>
```

## 13. Источники

- [Wazuh Rules XML](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [MITRE ATT&CK T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Wazuh](../guides/wazuh_rules_guide.md)
