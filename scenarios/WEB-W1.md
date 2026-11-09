# WEB-W1 — Reflected XSS в OWASP AspGoat (Windows Server / IIS)

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

> **Перед выполнением.** Пройдите проверку стенда. `IF_KALI` обозначает интерфейс Router с адресом `192.168.50.1/24`, `IF_TARGET` — с `192.168.60.1/24`; это обозначения ролей, а не буквальные имена интерфейсов. Команды `tcpdump` ниже определяют интерфейс по адресу автоматически. Пустой результат определения означает ошибку адресации — её нужно устранить до захвата. Стендовая команда `lab5-suricata-mode` должна быть установлена и настроена в выданном образе Router.

**На Router перед первым опытом:**

```bash
ip -br -4 addr
command -v lab5-suricata-mode
sudo lab5-suricata-mode status
```

После захвата завершите `tcpdump` сочетанием `Ctrl+C`. **На Kali**, из отдельного терминала, скопируйте файлы с Router:

```zsh
mkdir -p ~/pcap_storage
read -r 'ROUTER_USER?Имя пользователя на Router: '
scp "${ROUTER_USER}@192.168.50.1:/tmp/web-*.pcap" ~/pcap_storage/
```

Команда ввода рассчитана на стандартную Zsh Kali. На Router файлы захвата должны быть доступны этому пользователю для чтения. В Wireshark открывайте файлы из `~/pcap_storage`; сохраняйте разные имена для режимов и точек захвата. Для повторного запроса ради PCAP используйте тот же `curl` с теми же параметрами; если тело ответа уже исследовано, направляйте его в `/dev/null` (`-sS -o /dev/null`).

**Заполненное руководство преподавателя и образец отчёта по Suricata IDS/IPS**  
**Дата экспериментов:** 01.11.2026  
**Вариант:** WEB-W1 (Windows)  
**Тестовый объект:** `lab-5-windows-ep`, Microsoft IIS 10.0, OWASP AspGoat (`192.168.60.20:8081`)

> **Назначение.** Документ фиксирует воспроизведённую на учебном изолированном стенде атаку, фактически полученные результаты и эталонные правила. Для обучающихся предусмотрен отдельный `WEB-W1_Student_Guide_Report.md`: в нём **нет готовых сигнатур и заполненных результатов**. Рассматривается **только Suricata IDS/IPS**, без Wazuh и SIEM. Снимки из исходного архива отобраны и обрезаны; видимые значения ASP.NET cookie скрыты. Исходные PCAP с действительными сессионными данными не публикуются.

## 1. Цель работы и схема эксперимента

**Цель:** исследовать отражённую межсайтовую сценарную атаку (Reflected XSS), обнаружить её признаки в HTTP-запросе с помощью Suricata IDS, переключить сигнатуру в IPS для предотвращения передачи запроса и подтвердить прохождение обычного HTTP-трафика.

**Принцип уязвимости.** Пользовательский параметр `query` попадает в HTML-страницу без необходимого контекстного экранирования. Код из параметра выполняется **в браузере клиента**, а не в командной оболочке Windows Server. При OFF/IDS это подтверждается появлением диалога `WEB-W1`. Сетевая IPS блокирует известную тестовую нагрузку, но **не устраняет исходную уязвимость веб-приложения**.

| Узел | Адрес / интерфейсы | Роль |
|---|---|---|
| `lab-5-attack` (Kali Linux, Firefox) | `192.168.50.10` | Разведка, авторизованный HTTP-запрос, запуск JavaScript, анализ PCAP |
| `lab-5-router` (Debian) | `IF_KALI: 192.168.50.1`; `IF_TARGET: 192.168.60.1` | Маршрутизация; Suricata IDS/IPS, захват трафика до и после контроля |
| `lab-5-windows-ep` (Windows Server) | `192.168.60.20`, TCP/80 и TCP/8081 | Microsoft IIS 10.0, OWASP AspGoat |

**Исследуемый маршрут:** `http://192.168.60.20:8081/Home/ReflectedXSS`  
**Атакующий параметр:** `query` (HTTP GET)  
**Тестовая нагрузка:** `<script>alert('WEB-W1')</script>`  
**Контрольное значение:** `WEB_W1_TEST`  
**Эталонный SID:** `1002101`.

Вход в AspGoat выполняется через Firefox **до** атакующего запроса. Неавторизованный `curl` получает `302` на `/Account/Login`; поэтому использовать ответ неавторизованного `curl` в качестве доказательства XSS некорректно.

## 2. Сетевая разведка и проверка приложения

**ВМ: `lab-5-attack` (Kali). Листинг 1 — поиск веб-сервисов:**

```bash
nmap -Pn -sT -sV -p 80,8081 --reason 192.168.60.20
```

![Разведка IIS на портах 80 и 8081](../images/WEB-W1/01-recon.png)

*Рисунок 1 — Nmap обнаружил `80/tcp open` и `8081/tcp open`, сервис Microsoft IIS httpd 10.0.*

**Проверка перенаправления:**

**ВМ: `lab-5-attack` (Kali). Листинг 2:**

```bash
curl -sS --max-time 10 -o /dev/null \
  -w 'HTTP=%{http_code}; redirect=%{redirect_url}\n' \
  'http://192.168.60.20:8081/Home/ReflectedXSS'
```

**Наблюдение:** до авторизации возвращается HTTP `302` с переходом на `/Account/Login?ReturnUrl=...`. Главная страница `/` доступна (`200`). Проверка других разделов `/Home/SqlInjection` и `/Home/XXE` также дала `302`, однако это не входит в испытание WEB-W1.

**ВМ: `lab-5-attack` (Firefox).** В браузере выполнен вход в AspGoat, после чего открыта страница `/Home/ReflectedXSS`, доступна форма `Vulnerable Form`.

## 3. Эксперимент OFF — эксплуатация без Suricata

### 3.1 Подготовка

**ВМ: `lab-5-router` (Debian). Листинг 3 — отключение защиты:**

```bash
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status
```

**Фактически:** `OFF`.

**ВМ: `lab-5-router` (Debian), отдельный терминал. Листинг 4 — захват до отправки запроса:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w1-off.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

### 3.2 Воспроизведение Reflected XSS

**ВМ: `lab-5-attack` (Kali, авторизованный Firefox).** На странице `http://192.168.60.20:8081/Home/ReflectedXSS` в поле `Search` введено:

```html
<script>alert('WEB-W1')</script>
```

После нажатия `Submit` браузер вывел диалог с текстом `WEB-W1`.

![Выполнение тестового JavaScript при OFF](../images/WEB-W1/02-off-xss.png)

*Рисунок 2 — Reflected XSS: в Firefox выполнился внедрённый JavaScript, отображён диалог `WEB-W1`.*

**Результат:** атака воспроизведена, однако доказан именно **клиентский эффект XSS**, а не выполнение команд на Windows Server.

После завершения HTTP-запроса запись `tcpdump` остановлена `Ctrl+C`.

### 3.3 Анализ HTTP-запроса

В Wireshark был просмотрен файл `web-w1-off.pcap`, использован фильтр:

```wireshark
http.request && http.request.uri contains "ReflectedXSS"
```

![Декодированный URI с XSS](../images/WEB-W1/03-off-http-uri.png)

*Рисунок 3 — В HTTP GET присутствует параметр `query` с XSS; Wireshark показал декодированный URI.*

В переданном по сети URI полезная нагрузка URL-кодирована:

```http
GET /Home/ReflectedXSS?query=%3Cscript%3Ealert%28%27WEB-W1%27%29%3C%2Fscript%3E HTTP/1.1
```

После percent-decoding значение запроса равно `<script>alert('WEB-W1')</script>`. Именно этот признак позже проверяется в нормализованном буфере Suricata `http.uri`, а не по сырому виду `%3Cscript%3E`.

**Ограничение первоначального захвата:** Wireshark отобразил предупреждение `TCP Previous segment not captured`. Запрос с XSS непосредственно виден, поэтому это не отменяет его наличие; при повторении эксперимента желательно записывать начало нового соединения полностью.

## 4. Разработка и включение сигнатуры IDS

### 4.1 Правило `alert`

**ВМ: `lab-5-router` (Debian). Листинг 5 — содержимое `/etc/suricata/rules/web-w1.rules`:**

```suricata
alert http 192.168.50.10 any -> 192.168.60.20 8081 (\
    msg:"WEB-W1 Reflected XSS detected"; \
    flow:established,to_server; \
    http.method; content:"GET"; \
    http.uri; \
    content:"/Home/ReflectedXSS?query="; startswith; \
    content:"<script>"; nocase; \
    content:"alert("; nocase; \
    sid:1002101; rev:1; \
)
```

**Логика:**

| Элемент | Функция |
|---|---|
| `alert http` | Регистрация события, без блокирования |
| `flow:established,to_server` | Анализ HTTP-запросов в установленном соединении к серверу |
| `http.method; content:"GET"` | Проверка HTTP-метода |
| `http.uri` | Нормализованный URI, включая декодирование percent-encoded последовательностей |
| `startswith` | Маршрут `/Home/ReflectedXSS?query=` проверяется в начале URI |
| `content:"<script>"` и `content:"alert("` | Проверка характерных фрагментов **конкретной учебной полезной нагрузки** |
| `sid:1002101; rev:1` | Уникальный идентификатор и ревизия |

**Ограничения:** правило создано под известную комбинацию маршрута, тега `<script>` и `alert(`. Оно не обнаруживает все виды XSS (например, обработчики событий, иной JavaScript, другие способы кодирования/обхода). Кроме того, теги в безопасном контенте могут приводить к ложным срабатываниям. В реальной эксплуатации необходимы исправление контекстного HTML-экранирования и проверка защиты на уровне приложения.

В исходном ZIP со снимками **нет отдельной фотографии файла с правилом**. Поэтому достоверное содержимое приводится текстом; изображение не подменяется скриншотом другого этапа.

### 4.2 Загрузка правил и запуск IDS

**ВМ: `lab-5-router` (Debian). Листинг 6:**

```bash
sudo cp /etc/suricata/rules/web-w1.rules \
  /etc/suricata/rules/lab5-student.rules

sudo suricata -T \
  -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules

sudo lab5-suricata-mode ids
sudo lab5-suricata-mode status
```

Синтаксическая проверка и переключение выполнялись перед повторным тестом. На стенде активирован режим IDS.

## 5. Эксперимент IDS — регистрация без предотвращения

**ВМ: `lab-5-router` (Debian), отдельный терминал. Листинг 7 — входящий захват:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w1-ids.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**ВМ: `lab-5-attack` (Firefox).** Снова отправлено `<script>alert('WEB-W1')</script>` через авторизованную форму. Диалог `WEB-W1` появился повторно.

![XSS не блокируется IDS](../images/WEB-W1/04-ids-xss.png)

*Рисунок 4 — Режим IDS: JavaScript продолжает выполняться в браузере.*

**ВМ: `lab-5-router` (Debian). Листинг 8 — просмотр событий сигнатуры:**

```bash
sudo jq -r '
  select(.event_type == "alert")
  | select(.alert.signature_id == 1002101)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

![Событие IDS allowed](../images/WEB-W1/05-ids-allowed.png)

*Рисунок 5 — Событие Suricata с SID `1002101` и действием `allowed`.*

Фактическая запись: `2026-11-01T13:16:30.889027-0500`, подпись `WEB-W1 Reflected XSS detected`, действие `allowed`. Система обнаружила запрос, но не прервала его обработку.

## 6. Разработка сигнатуры IPS

**ВМ: `lab-5-router` (Debian). Листинг 9 — сохранение IDS и построение IPS:**

```bash
sudo lab5-suricata-mode off
sudo cp /etc/suricata/rules/web-w1.rules \
  /etc/suricata/rules/web-w1-ids.rules

sudo sed 's/^alert http /drop http /' \
  /etc/suricata/rules/web-w1-ids.rules \
  | sudo tee /etc/suricata/rules/web-w1-ips.rules > /dev/null
```

**Реализованное IPS-правило:**

```suricata
drop http 192.168.50.10 any -> 192.168.60.20 8081 (\
    msg:"WEB-W1 Reflected XSS detected"; \
    flow:established,to_server; \
    http.method; content:"GET"; \
    http.uri; \
    content:"/Home/ReflectedXSS?query="; startswith; \
    content:"<script>"; nocase; \
    content:"alert("; nocase; \
    sid:1002101; rev:1; \
)
```

Изменено действие `alert` → `drop`; логика сопоставления запроса сохранена.

**ВМ: `lab-5-router` (Debian). Листинг 10 — включение IPS:**

```bash
sudo cp /etc/suricata/rules/web-w1-ips.rules \
  /etc/suricata/rules/lab5-student.rules

sudo suricata -T \
  -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules

sudo lab5-suricata-mode ips
sudo lab5-suricata-mode status
```

## 7. Эксперимент IPS — предотвращение XSS

### 7.1 Одновременная регистрация входящего и выходящего трафика

**ВМ: `lab-5-router`, терминал № 1 — интерфейс `IF_KALI`. Листинг 11:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w1-ips-in.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**ВМ: `lab-5-router`, терминал № 2 — интерфейс `IF_TARGET`. Листинг 12:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w1-ips-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

Оба захвата запущены **до** отправки XSS и остановлены **после** запроса.

### 7.2 Проверка Firefox и журнала

**ВМ: `lab-5-attack` (Firefox).** Повторно отправлена прежняя XSS-нагрузка. Нового диалога `WEB-W1` не возникло. Само отсутствие диалога не является достаточным доказательством — оно сопоставлено с журналом `blocked` и двумя PCAP.

![Попытка XSS при IPS без нового диалога](../images/WEB-W1/06-ips-browser.png)

*Рисунок 6 — Попытка отправки XSS при активной IPS; новое выполнение JavaScript не наблюдается.*

**ВМ: `lab-5-router` (Debian). Листинг 13 — события `1002101`:**

```bash
sudo jq -r '
  select(.event_type == "alert" and .alert.signature_id == 1002101)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

![События allowed и blocked](../images/WEB-W1/07-ips-allowed-blocked.png)

*Рисунок 7 — Для одного SID `1002101` зафиксированы `allowed` (IDS) и `blocked` (IPS).*

Фактическая запись IPS: `2026-11-01T13:27:49.956679-0500`, действие `blocked`.

### 7.3 Сопоставление трафика на входе и выходе

При просмотре PCAP в Wireshark использовались фильтры `http` (вход) и `tcp.port == 8081` (выход). Секреты авторизации скрыты в публикуемых копиях иллюстраций.

![XSS GET виден на входе IPS](../images/WEB-W1/08-ips-in-request.png)

*Рисунок 8 — На `IF_KALI` зарегистрирован HTTP GET с декодированным XSS-параметром `query`.*

![Только TCP handshake на выходе IPS](../images/WEB-W1/09-ips-out-handshake.png)

*Рисунок 9 — На `IF_TARGET` для того же соединения зарегистрированы только SYN, SYN/ACK, ACK; HTTP GET отсутствует.*

**Итог анализа:** Suricata разрешила установление TCP-соединения, но заблокировала передачу полезной нагрузки HTTP GET к Windows Server. Отсутствие HTTP на выходе подтверждается именно захватом, а не одним сообщением браузера.

## 8. Контроль при IPS — штатный запрос проходит

Защита осталась активной в режиме `IPS`. В новом эксперименте в запрос передано значение `WEB_W1_TEST` без JavaScript.

**ВМ: `lab-5-router` (Debian). Листинг 14 — выходной захват:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w1-control-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**ВМ: `lab-5-attack` (Kali, авторизованный Firefox).** Открыта страница:

```text
http://192.168.60.20:8081/Home/ReflectedXSS?query=WEB_W1_TEST
```

![Обычный поиск при активной IPS](../images/WEB-W1/10-control-browser.png)

*Рисунок 10 — При включённой IPS поиск `WEB_W1_TEST` успешно отобразился в AspGoat.*

![Разрешённый HTTP 200 OK](../images/WEB-W1/11-control-http-200.png)

*Рисунок 11 — На выходном интерфейсе зафиксированы `GET /Home/ReflectedXSS?query=WEB_W1_TEST` и `HTTP/1.1 200 OK`.*

Проверка доказывает **селективное блокирование**: установленная тестовая сигнатура препятствует конкретному XSS-запросу и пропускает обычный поиск на том же маршруте.

## 9. Сводные результаты

| Испытание | Наблюдение в Firefox / HTTP | Событие Suricata | Анализ сети |
|---|---|---|---|
| OFF — XSS | Выполнен `alert('WEB-W1')` | Suricata выключена | GET с XSS присутствует |
| IDS — XSS | JavaScript выполнен | SID `1002101`, `allowed` | Обнаружение без блокирования |
| IPS — XSS | Нового диалога нет | SID `1002101`, `blocked` | GET на входе есть, на выходе отсутствует |
| IPS — штатный ввод | Строка `WEB_W1_TEST` отображена | Блокирования штатного запроса не наблюдалось | GET и ответ `HTTP/1.1 200 OK` проходят |

### Итоговый вывод

Для учебного HTTP GET с Reflected XSS на Windows Server под IIS режим IDS **обнаружил, но не предотвратил** передачу запроса; IPS с правилом `drop` **пресекла передачу совпадающей с сигнатурой нагрузки**. Контрольный запрос подтвердил сохранение доступности разрешённого содержимого. Эксперимент одновременно показывает ограничения сигнатурной защиты: она не исправляет генерацию небезопасного HTML на стороне AspGoat, а выполненное правило ориентировано на конкретный формат XSS.

### Окончание эксперимента

**ВМ: `lab-5-router` (Debian). Листинг 15 — сохранение правил и возврат стенда:**

```bash
sudo ls -l /etc/suricata/rules/web-w1*.rules
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status
```

**Правила для эталона:** `/etc/suricata/rules/web-w1-ids.rules`, `/etc/suricata/rules/web-w1-ips.rules`. Файл `/etc/suricata/rules/lab5-student.rules` — активный файл правил при выборе режима. Перед следующей работой проверить его содержимое.

**Границы методики:** лабораторная работа проводится в изолированной тестовой сети; действия адресованы только специально развёрнутому уязвимому приложению. Не следует распространять необработанные PCAP или изображения, содержащие значения cookie аутентификации.


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)
