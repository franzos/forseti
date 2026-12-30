# Баннер администратора (admin_shell.html)
admin-banner-label = АДМИН
admin-banner-body = Вы на привилегированной поверхности. Действия здесь записываются в журнал аудита.

# Заголовок боковой панели навигации администратора (admin_nav.html)
admin-nav-heading = Администрирование
admin-nav-subtitle = Инструменты оператора

# Заголовки разделов навигации администратора
admin-nav-section-system = Система
admin-nav-section-access = Доступ
admin-nav-section-linux = Linux

# Подписи пунктов навигации администратора
admin-nav-status = Статус
admin-nav-configuration = Конфигурация
admin-nav-audit = Аудит
admin-nav-webhooks = Веб-хуки
admin-nav-license = Лицензия
admin-nav-identities = Личности
admin-nav-sessions = Сеансы
admin-nav-clients = Клиенты OAuth2
admin-nav-resources = Ресурсы
admin-nav-trusted-issuers = Доверенные издатели
admin-nav-saml = SAML SSO
admin-nav-hosts = Хосты
admin-nav-accounts = Учётные записи

# Список личностей (identities_list.html)
admin-identities-page-title = Личности
admin-identities-subtitle = Личности под управлением Kratos и их состояние.
admin-identities-search-placeholder = Поиск по ID или почте
admin-identities-search-button = Найти
admin-identities-col-email = Эл. почта
admin-identities-col-state = Состояние
admin-identities-col-created = Создана
admin-identities-empty = Личности не найдены.
admin-identities-prev = К началу
admin-identities-next = Следующая страница

# Сведения о личности (identity_show.html)
admin-identity-status-active = активна
admin-identity-recovery-code-heading = Код восстановления (показан один раз)
admin-identity-recovery-link-heading = Ссылка для восстановления
admin-identity-recovery-note = Передайте это пользователю по доверенному каналу. Повторно это не будет показано.
admin-identity-section-actions = Действия
admin-identity-action-generate-recovery = Сгенерировать код восстановления
admin-identity-action-disable = Отключить
admin-identity-action-enable = Включить
admin-identity-action-delete = Удалить
admin-identity-action-reset-second-factors = Сбросить 2FA
dialog-reset-second-factors-failed-title = Не удалось сбросить 2FA
dialog-reset-second-factors-body-native = Будут удалены приложение-аутентификатор, ключи безопасности и коды восстановления личности. Passkey сохраняются, как и сеансы браузера, прошедшие второй фактор; остальные завершаются. Пользователь входит без второго фактора, пока снова не настроит 2FA.
dialog-reset-second-factors-body-kratos = Будут удалены приложение-аутентификатор, ключи безопасности и коды восстановления личности. Passkey сохраняются. Все сеансы браузера личности завершаются. Пользователь входит без второго фактора, пока снова не настроит 2FA.
admin-identity-action-remove-password = Удалить пароль
dialog-remove-password-failed-title = Не удалось удалить пароль
dialog-remove-password-body-native = Будет удалён пароль личности. Все сеансы браузера личности завершаются, её вход через OAuth и разрешения приложений отзываются, а пользователь получает письмо об изменении. Если пароль был единственным способом входа, пользователь задаёт новый через восстановление аккаунта.
dialog-remove-password-body-kratos = Будет удалён пароль личности. Все сеансы браузера личности завершаются, её вход через OAuth и разрешения приложений отзываются. Kratos отклоняет удаление, если пароль является единственным способом входа; сеансы браузера завершаются в любом случае.
dialog-identity-disable-body = Личность больше не сможет войти. Её вход через OAuth, разрешения приложений и сеансы браузера Forseti отзываются. Если у неё есть учётная запись Linux, она отключается; открытый сеанс SSH остаётся открытым. Повторное включение личности ничего из этого не восстанавливает.
admin-identity-section-traits = Атрибуты
admin-identity-section-addresses = Подтверждаемые адреса
admin-identity-addresses-empty = У этой личности нет подтверждаемых адресов.
admin-identity-status-verified = подтверждён
admin-identity-status-pending = ожидает
admin-identity-section-credentials = Учётные данные
admin-identity-credentials-empty = Учётные данные не настроены.
admin-identity-section-sessions = Недавние сеансы
admin-identity-sessions-empty = Истории сеансов нет.
admin-identity-action-revoke-session = Отозвать сеанс

# Выбор личности (identity_picker.html)
admin-identity-picker-page-title = Выбрать пользователя
admin-identity-picker-subtitle = Выберите личность, чтобы продолжить.
admin-identity-picker-invalid-return = Недопустимая цель возврата.
admin-identity-picker-search-placeholder = Поиск по ID или почте
admin-identity-picker-search-button = Найти
admin-identity-picker-col-email = Эл. почта
admin-identity-picker-col-state = Состояние
admin-identity-picker-col-created = Создана
admin-identity-picker-empty = Личности не найдены.
admin-identity-picker-action-select = Выбрать
admin-identity-picker-prev = К началу
admin-identity-picker-next = Следующая страница

# Список сеансов (sessions_list.html)
admin-sessions-page-title = Сеансы
admin-sessions-subtitle = Все сеансы, известные Kratos, по всем личностям.
admin-sessions-filter-active-only = Только активные сеансы
admin-sessions-col-identity = Личность
admin-sessions-col-authenticated = Аутентифицирован
admin-sessions-col-expires = Истекает
admin-sessions-col-device = Устройство
admin-sessions-empty = Нет сеансов для показа.
admin-sessions-action-revoke = Отозвать
admin-sessions-prev = К началу
admin-sessions-next = Следующая страница

# Универсальный диалог подтверждения (confirm.html)
admin-confirm-cancel = Отмена

# Страница запрета доступа (forbidden.html)
admin-forbidden-back = Назад к панели управления

# Страница ошибки администратора (error.html)
admin-error-back = Назад к статусу администратора

# Список клиентов (clients_list.html)
admin-clients-page-title = Клиенты OAuth2
admin-clients-subtitle = Зарегистрированные доверяющие стороны OAuth2.
admin-clients-action-new = Новый клиент
admin-clients-search-placeholder = Поиск по имени или ID клиента
admin-clients-filter-all-types = Все типы
admin-clients-filter-all-verifications = Все статусы проверки
admin-clients-filter-verified = Проверенные
admin-clients-filter-unverified = Непроверенные
admin-clients-search-button = Найти
admin-clients-col-name = Имя
admin-clients-col-type = Тип
admin-clients-col-grants = Разрешения
admin-clients-col-created = Создан
admin-clients-badge-unverified-title = Не проверен администратором
admin-clients-badge-self-registered = Саморегистрация
admin-clients-badge-self-registered-title = Зарегистрирован через /oauth2/register (RFC 7591)
admin-clients-badge-claim-org = Организация не подтверждена
admin-clients-badge-claim-org-title = Запрашивает groups или org. Оба берутся из организации Default, пока оператор не выберет другую.
admin-clients-empty = Нет зарегистрированных клиентов.
admin-clients-prev = К началу
admin-clients-next = Следующая страница

# Общие значки клиентов (clients_list.html, client_show.html)
admin-client-badge-verified = Проверен
admin-client-badge-unverified = Не проверен
admin-client-badge-unverified-title = Администратор не проверил этого клиента. Экран согласия предупреждает конечных пользователей.

# Заголовки страницы формы клиента (client_form.html)
admin-client-form-title-new = Новый клиент
admin-client-form-title-edit = Изменить клиента
admin-client-form-heading-new = Новый клиент OAuth2
admin-client-form-heading-edit = Изменить клиента
admin-client-form-preset-note = Для этого типа значения по умолчанию заполнены заранее.
admin-client-form-preset-change = Изменить тип

# Общие поля формы клиента (client_form.html, форма редактирования client_show.html)
admin-client-field-name = Имя клиента
admin-client-field-grant-types = Типы предоставления
admin-client-grant-auth-code-hint = (вход по инициативе пользователя)
admin-client-grant-refresh-hint = (долгоживущие сеансы)
admin-client-grant-client-creds-hint = (между сервисами)
admin-client-grant-device-hint = (устройства с ограниченным вводом)
admin-client-grant-jwt-bearer-hint = (утверждение доверенного издателя)
admin-client-field-response-types = Типы ответа
admin-client-field-scope = Область доступа
admin-client-field-scope-hint = Области доступа OAuth2, разделённые пробелами.
admin-client-field-claim-org = Организация для claims groups и org
admin-client-field-claim-org-hint = Claims groups и org берутся только из этой организации; пользователь, который в ней не состоит, не получает групп. При выборе всех организаций groups содержит slug-организации/slug-команды, а org соответствует активной организации пользователя.
admin-client-field-claim-org-sign-out = При сохранении нового выбора или его первом подтверждении доступ приложения ко всем учётным записям пользователей прекращается, и пользователям нужно войти снова. Приложение с собственной сессией может оставаться авторизованным до её окончания.
admin-client-grants-outdated = После сохранения организации для claims groups и org сеансы завершены не у всех пользователей этого приложения. У некоторых могут оставаться claims прежней организации. Сохраните клиент ещё раз, чтобы завершить.
admin-client-claim-org-all = Все организации (groups в виде slug-организации/slug-команды)
admin-client-claim-org-unconfirmed = Не подтверждено (действует как Default)
admin-client-claim-org-unknown = Неизвестная организация
admin-client-field-redirect-uris = URI перенаправления
admin-client-field-redirect-uris-hint = По одному на строку (или через запятую).
admin-client-field-post-logout-uris = URI перенаправления после выхода
admin-client-section-logout-fanout = Рассылка выхода OIDC
admin-client-section-logout-fanout-desc = Когда пользователь завершает сеанс через Forseti, сервер авторизации уведомляет клиентов по этим URI, чтобы каждое приложение очистило свой локальный сеанс. Оставьте пустым, чтобы исключить этого клиента из рассылки.
admin-client-field-backchannel-uri = URI выхода по обратному каналу
admin-client-field-backchannel-uri-hint = Сервер авторизации отправляет сюда POST с подписанным токеном выхода (сервер-серверу). Обычно имеет смысл только для веб-приложений с серверным рендерингом и BFF.
admin-client-field-backchannel-sid-prefix = Требовать
admin-client-field-backchannel-sid-suffix = утверждение в токене выхода по обратному каналу
admin-client-field-backchannel-sid-short = утверждение
admin-client-field-frontchannel-uri = URI выхода по прямому каналу
admin-client-field-frontchannel-uri-hint = Сервер авторизации загружает этот URL во фрейм при выходе, чтобы каждое приложение очистило свои cookie сеанса в браузере.
admin-client-field-frontchannel-sid-prefix = Требовать
admin-client-field-frontchannel-sid-middle = +
admin-client-field-frontchannel-sid-suffix = параметры запроса при выходе по прямому каналу
admin-client-field-frontchannel-sid-short = параметры запроса
admin-client-field-token-auth = Метод аутентификации на конечной точке токена
admin-client-token-auth-post-hint = (секрет в теле POST)
admin-client-token-auth-basic-hint = (секрет в заголовке Authorization)
admin-client-token-auth-none-hint = (публичный клиент, PKCE)
admin-client-token-auth-none-short = нет (публичный + PKCE)
admin-client-field-id-token-alg = Алгоритм подписи токенов
admin-client-token-auth-private-key-jwt-hint = (подписанный JWT, без секрета)
admin-client-field-jwks = Открытые ключи (JWK Set)
admin-client-field-jwks-uri = URL JWK Set
admin-client-field-jwks-hint = Для private_key_jwt: вставьте открытый JWK Set клиента или укажите https-URL, по которому он доступен, но не оба. Ключи RSA от 2048 бит или ключи EC P-256.
admin-client-field-jwks-hint-hydra = Для private_key_jwt: вставьте открытый JWK Set клиента. Ключи RSA от 2048 бит или ключи EC P-256. Hydra проверяет утверждения как RS256, если алгоритм подписи клиента не задан через административный API Hydra. Клиент, у которого там задан URL JWK Set, сохраняет его и не может дополнительно хранить ключи здесь.
admin-client-field-request-uris = URI объектов запроса
admin-client-field-request-uris-hint = Один https-URL на строку. Клиент может передавать request_uri только с одним из них и подписывает объекты запроса ключами выше.
admin-client-field-token-lifespans = Время жизни токенов
admin-client-field-token-lifespans-hint = Одна пара field=value на строку, например client_credentials_grant_access_token_lifespan=10m. Значения задаются длительностью, например 1h или 30m; для пропущенного поля действует значение сервера по умолчанию.
admin-client-field-audience = Список разрешённых аудиторий
admin-client-field-audience-hint-short = По одному на строку. Клиент может запрашивать только зарегистрированные здесь значения аудитории.
admin-client-field-require-pkce = Требовать PKCE (информационно)
admin-client-field-skip-consent = Доверенный клиент (пропускать экран согласия)
admin-client-field-skip-username-prompt = Не запрашивать имя пользователя у новых пользователей
admin-client-field-webhook-url = URL веб-хука удаления аккаунта
admin-client-action-cancel = Отмена

# Страница просмотра клиента (client_show.html)
admin-client-action-revoke-verification = Отозвать проверку
admin-client-action-mark-verified = Отметить как проверенного
admin-client-action-rotate-secret = Сменить секрет
admin-client-action-delete = Удалить
admin-client-credentials-heading = Учётные данные: показаны один раз
admin-client-credentials-note = Скопируйте их сейчас. Повторно они не будут показаны; перезагрузите страницу, чтобы скрыть. ID клиента и конечные точки выше не являются секретными и остаются видимыми.
admin-client-credentials-secret-label = Секрет клиента
admin-client-credentials-rat-label = Токен доступа для регистрации
admin-client-credentials-rat-note = Согласно RFC 7592: позволяет клиенту управлять собственной регистрацией (чтение/обновление/удаление) через API динамической регистрации клиентов Hydra. Его нельзя выпустить повторно, поэтому при сомнениях сохраните его.
admin-client-undoc-scopes-heading = Недокументированные области доступа
admin-client-section-logo = Логотип на экране согласия
admin-client-logo-intro = Показывается пользователям на экране согласия для этого приложения. Загружается здесь, а не берётся из logo_uri клиента, поэтому изображение отдаётся с этого сервера и IP-адрес пользователя не попадает в приложение до того, как он даст согласие.
admin-client-logo-file = Файл логотипа
admin-client-logo-hint = PNG, JPEG или WebP, до 256 КБ. Лучше всего подходят квадратные изображения.
admin-client-logo-remove = Удалить текущий логотип
admin-client-logo-save = Сохранить логотип
admin-client-section-connection = Сведения о подключении
admin-client-connection-intro = Вставьте это в конфигурацию клиента OIDC/OAuth на стороне приложения.
admin-client-conn-client-id = ID клиента
admin-client-conn-issuer = Издатель
admin-client-conn-discovery-url = URL обнаружения
admin-client-conn-auth-endpoint = Конечная точка авторизации
admin-client-conn-token-endpoint = Конечная точка токена
admin-client-conn-userinfo-endpoint = Конечная точка userinfo
admin-client-conn-jwks-uri = URI JWKS
admin-client-conn-end-session-endpoint = Конечная точка завершения сеанса
admin-client-section-config = Конфигурация
admin-client-config-sid-required = (требуется sid)
admin-client-config-iss-sid-required = (требуются iss+sid)
admin-client-not-configured = не настроено
admin-client-audience-none = нет
admin-client-config-token-auth = Аутентификация на конечной точке токена
admin-client-config-require-pkce = Требовать PKCE
admin-client-bool-yes = да
admin-client-bool-no = нет
admin-client-config-trusted = Доверенный (пропуск согласия)
admin-client-config-created = Создан
admin-client-config-provenance-audience = Аудитория
admin-client-config-provenance-audience-note = (заявлено вызывающей стороной DCR)
admin-client-config-provenance-url = Используется на
admin-client-config-provenance-url-note = (впервые замечено при согласии)
admin-client-config-webhook = Веб-хук удаления аккаунта
admin-client-section-edit = Редактирование
admin-client-action-save = Сохранить изменения
admin-client-action-back = Назад к списку

# Выбор типа клиента (client_type_picker.html)
admin-client-type-page-title = Новый клиент
admin-client-type-heading = Новый клиент OAuth2
admin-client-type-subtitle = Выберите тип приложения. Следующая страница — та же форма с уже заполненными правильными значениями по умолчанию, поэтому вы не сможете случайно получить нерабочую комбинацию.
admin-client-type-popular-heading = Популярные приложения
admin-client-type-action-cancel = Отмена

# Resource registry list (resources_list.html)
admin-resources-page-title = Реестр ресурсов
admin-resources-subtitle = Серверы ресурсов, разрешённые как аудитории токена доступа. Согласие выдаёт только аудиторию, совпадающую с включённой записью здесь.
admin-resources-action-new = Зарегистрировать ресурс
admin-resources-col-resource = Ресурс
admin-resources-col-name = Название
admin-resources-col-org = Организация
admin-resources-col-corroboration = Подтверждение
admin-resources-col-enabled = Включено
admin-resources-col-created = Создано
admin-resources-empty-prefix = Ресурсы не зарегистрированы.
admin-resources-empty-link = Зарегистрируйте один
admin-resources-empty-suffix = , чтобы разрешить его как аудиторию токена доступа.
admin-resources-corroboration-corroborated = Подтверждено
admin-resources-corroboration-mismatch = Несовпадение
admin-resources-corroboration-unreachable = Недоступно
admin-resources-corroboration-unchecked = Не проверено
admin-resources-status-enabled = Включено
admin-resources-status-disabled = Отключено
admin-resources-action-enable = Включить
admin-resources-action-disable = Отключить
admin-resources-action-recheck = Проверить снова
admin-resources-action-delete = Удалить
admin-resources-corroboration-note = Подтверждение носит информационный характер: Forseti запрашивает документ метаданных RFC 9728 ресурса и проверяет, что в нём указаны этот ресурс и этот издатель. Оно никогда не блокирует регистрацию или согласие.

# Resource registry new (resource_new.html)
admin-resources-new-page-title = Зарегистрировать ресурс
admin-resources-new-heading = Зарегистрировать ресурс
admin-resources-new-subtitle = Зарегистрированные ресурсы становятся аудиториями токена доступа, которые можно выдавать. Клиенты по-прежнему должны их запрашивать, а пользователь — давать согласие.
admin-resources-new-field-resource = Ресурс
admin-resources-new-field-resource-hint = Абсолютный URI (канонизированный: завершающий слэш и фрагмент удаляются) или дословный не-URI идентификатор для устаревших аудиторий, сравниваемый точно как введено.
admin-resources-new-field-name = Отображаемое имя
admin-resources-new-field-name-hint = Только для этого списка; по умолчанию — идентификатор ресурса.
admin-resources-field-claims = Claims токена доступа
admin-resources-field-claims-hint = Ключи из административных метаданных пользователя, которые попадают в токены доступа для этого ресурса, через пробел. Большинству ресурсов они не нужны.
admin-resources-claims-none = Нет
admin-resources-action-edit-claims = Изменить
admin-resources-claims-page-title = Claims токена доступа
admin-resources-claims-subtitle = Токены доступа с этим ресурсом в audience содержат эти ключи из административных метаданных пользователя, если они заданы. Hydra поднимает claim на верхний уровень токена, только если он указан в oauth2.allowed_top_level_claims; иначе он находится в ext.
admin-resources-claims-action-save = Сохранить claims
admin-resources-self-service-badge = Самообслуживание
admin-resources-self-service-heading = Самообслуживание
admin-resources-self-service-subtitle = Пользователи задают значение одного claim на странице настроек после входа у внешнего OIDC-издателя, что подтверждает, что значение принадлежит им. Оставьте все поля пустыми, чтобы отключить самообслуживание.
admin-resources-self-service-field-claim = Claim
admin-resources-self-service-field-claim-hint = Один из claims токена доступа выше. Ни один другой ресурс не может его указывать.
admin-resources-self-service-field-issuer = URL издателя
admin-resources-self-service-field-issuer-hint = Точно так, как он указан в discovery-документе издателя, символ в символ, с завершающим слэшем или без. У Forgejo его нет.
admin-resources-self-service-field-client-id = ID клиента
admin-resources-self-service-field-client-id-hint = Публичный OAuth-клиент у издателя с PKCE и URI перенаправления /settings/resource-claims/callback на этом Forseti.
admin-resources-self-service-field-template = Шаблон значения
admin-resources-self-service-field-template-hint = Буквы, цифры, '_', '.', ':' и '-', ровно один {"{sub}"} (subject у издателя) и не более одного {"{uuid}"} (вводит пользователь). Forgejo: u:{"{sub}"}:{"{uuid}"}
admin-resources-self-service-field-id-token-alg = Алгоритм ID token
admin-resources-self-service-field-id-token-alg-hint = Необязательно. id_token_signed_response_alg издателя: принимается только этот алгоритм. Пустое поле принимает RS256, RS384, RS512, PS256, PS384, PS512 и ES384; ES256 принимается, только если указан здесь.
admin-resources-new-field-org = Организация
admin-resources-new-org-hint = Организация, которой принадлежит этот ресурс.
admin-resources-new-org-pinned-part1 = Будет зарегистрирован в
admin-resources-new-org-pinned-part2 = ; хост ресурса должен быть одним из её подтверждённых доменов.
admin-resources-new-action-submit = Зарегистрировать
admin-resources-new-action-cancel = Отмена

# Страница статуса (status.html)
admin-status-page-title = Статус
admin-status-heading = Состояние системы
admin-status-subtitle = Актуальное состояние компонентов IdP, очереди курьера и версий сборки.
admin-status-issuer-label = Издатель
admin-status-issuer-config-link = Показать конфигурацию →
admin-status-warning-db-label = База данных
admin-status-warning-db-body = sqlite + развёртывание, похожее на продакшн. Конфигурации с несколькими экземплярами повредят базу данных. Для высокой доступности перейдите на Postgres.
admin-status-warning-webhook-label = Рассылка веб-хуков
admin-status-dead-webhook-count =
    { $count ->
        [one] { $count } недоставленная строка веб-хука удаления аккаунта
        [few] { $count } недоставленные строки веб-хука удаления аккаунта
        [many] { $count } недоставленных строк веб-хука удаления аккаунта
       *[other] { $count } недоставленных строк веб-хука удаления аккаунта
    }
admin-status-dead-webhook-middle = (получатели не уведомляются).
admin-status-dead-webhook-open = Открыть /admin/webhooks
admin-status-dead-webhook-action = чтобы поставить в очередь заново или отклонить.
admin-status-section-services = Сервисы
admin-status-col-service = Сервис
admin-status-col-state = Состояние
admin-status-col-detail = Подробности
admin-status-state-up = работает
admin-status-state-down = недоступен
admin-status-section-courier = Очередь курьера
admin-status-courier-pending = В ожидании (в очереди)
admin-status-courier-failed = С ошибкой (заброшено)
admin-status-courier-last-webhook = Последний веб-хук аудита
admin-status-courier-never = никогда
admin-status-section-audit = Аудит
admin-status-audit-write-failures = Ошибки записи аудита (с момента запуска)
admin-status-audit-write-failures-note-prefix = Строки можно восстановить из структурированных
admin-status-audit-write-failures-note-suffix = строк stderr, выводимых Forseti в момент сбоя.
admin-status-audit-webhook-rejected = Веб-хук аудита отклонён (с момента запуска)
admin-status-audit-webhook-rejected-note-prefix = Некорректные полезные нагрузки или неизвестные действия, вероятно, несоответствие хука/конфигурации Kratos. Проверьте
admin-status-audit-webhook-rejected-note-suffix = предупреждающие журналы.
admin-status-audit-freshness = Аномалии актуальности веб-хука аудита (с момента запуска)
admin-status-audit-freshness-note = Полезные нагрузки помечены как устаревшие или с будущей датой, обычно из-за медленного потока или расхождения часов. Строки всё равно записываются и помечаются.
admin-status-audit-webhook-accept-list = Записи списка разрешённых токенов аудит-вебхука
admin-status-audit-webhook-last-matched = Последняя сработавшая запись аудит-вебхука
admin-status-audit-webhook-last-matched-none = нет с момента запуска
admin-status-section-license = Лицензия
admin-status-license-oss-prefix = Развёртывание уровня OSS.
admin-status-license-oss-link = Активируйте лицензию
admin-status-license-oss-suffix = чтобы открыть премиум-возможности.
admin-status-section-build = Версии сборки
admin-status-build-forseti = Forseti
admin-status-build-kratos = Kratos
admin-status-build-hydra = Hydra
admin-status-build-database = База данных

# Страница конфигурации (configuration.html)
admin-config-page-title = Конфигурация
admin-config-subtitle = Как настроен этот провайдер идентификации: конечные точки и возможности OIDC, ключи подписи и схемы личностей Kratos.
admin-config-discovery-warning-label = Обнаружение OIDC
admin-config-discovery-warning-body = Не удалось получить документ обнаружения Hydra. Конечные точки и возможности скрыты, пока он снова не станет доступен.
admin-config-section-oidc = Конечные точки OIDC
admin-config-field-issuer = Издатель
admin-config-field-discovery-url = URL обнаружения
admin-config-field-authorization = Авторизация
admin-config-field-token = Токен
admin-config-field-userinfo = Userinfo
admin-config-field-jwks = JWKS
admin-config-field-end-session = Завершение сеанса
admin-config-field-registration = Регистрация (DCR)
admin-config-field-revocation = Отзыв
admin-config-section-capabilities = Возможности
admin-config-cap-scopes = Области доступа
admin-config-cap-grant-types = Типы предоставления
admin-config-cap-response-types = Типы ответа
admin-config-cap-token-auth-methods = Методы аутентификации на конечной точке токена
admin-config-cap-pkce-methods = Методы PKCE
admin-config-cap-id-token-signing-algs = Алгоритмы подписи ID-токена
admin-config-cap-subject-types = Типы субъекта
admin-config-cap-backchannel-logout = Выход по обратному каналу
admin-config-cap-frontchannel-logout = Выход по прямому каналу
admin-config-cap-yes = Да
admin-config-cap-no = Нет
admin-config-section-signing-keys = Ключи подписи (JWKS)
admin-config-signing-keys-unavailable = Недоступно: не удалось получить открытые ключи Hydra.
admin-config-signing-keys-empty = Hydra не объявила ключей подписи.
admin-config-col-key-id = ID ключа
admin-config-col-alg = Алгоритм
admin-config-col-type = Тип
admin-config-col-use = Назначение
admin-config-section-schemas = Схемы личностей Kratos
admin-config-schemas-unavailable = Недоступно: не удалось получить схемы личностей из Kratos.
admin-config-schemas-empty = Схемы личностей не зарегистрированы.

# Список аудита (audit.html)
admin-audit-page-title = Аудит
admin-audit-subtitle = Журнал событий только для добавления. Записывает действия администратора на стороне Forseti, предоставления OAuth, изменения сеансов и завершения потоков Kratos, доставленные через веб-хук. Срок хранения настраивается оператором (`[audit].audit_retention_days`); очистка — это подкоманда CLI, а не автоматический процесс.
admin-audit-filter-email = Почта содержит
admin-audit-filter-action = Префикс действия
admin-audit-filter-severity = Важность
admin-audit-filter-since = С момента
admin-audit-severity-any = Любая
admin-audit-severity-info = Инфо
admin-audit-severity-warning = Предупреждение
admin-audit-severity-error = Ошибка
admin-audit-severity-critical = Критическая
admin-audit-filter-button = Фильтровать
admin-audit-col-target = Цель
admin-audit-col-severity = Важность
admin-audit-col-when = Когда
admin-audit-col-actor = Инициатор
admin-audit-col-action = Действие
admin-audit-col-actions = Действия
admin-audit-empty = Ни одно событие не соответствует текущим фильтрам.
admin-audit-badge-critical = критическая
admin-audit-badge-error = ошибка
admin-audit-badge-warning = предупреждение
admin-audit-action-view = Просмотр
admin-audit-prev = ‹ Назад
admin-audit-next = Далее ›

# Сведения об аудите (audit_show.html)
admin-audit-back = ← Назад к аудиту
admin-audit-show-section-event = Событие
admin-audit-show-outcome = Результат
admin-audit-show-success = успех
admin-audit-show-failure = сбой
admin-audit-show-section-actor = Инициатор
admin-audit-show-field-kind = Вид
admin-audit-show-field-email = Эл. почта
admin-audit-show-none = нет
admin-audit-show-field-identity-id = ID личности
admin-audit-show-section-target = Цель
admin-audit-show-field-label = Метка
admin-audit-show-deleted = (удалено)
admin-audit-show-field-target-id = ID цели
admin-audit-show-section-metadata = Метаданные
admin-audit-show-section-request-context = Контекст запроса
admin-audit-show-field-ip-hash = Хеш IP
admin-audit-show-field-user-agent = User agent
admin-audit-show-field-request-id = ID запроса
admin-audit-show-field-org-id = ID организации

# Список веб-хуков (webhooks.html)
admin-webhooks-page-title = Веб-хуки
admin-webhooks-heading = Недоставленные веб-хуки
admin-webhooks-subtitle = Уведомления об удалении аккаунта, исчерпавшие повторные попытки (12 попыток или 72 часа, что наступит раньше). Нажмите на строку, чтобы увидеть полную полезную нагрузку и последнюю ошибку, или поставьте в очередь заново из сводки, если уверены, что получатель снова работает.
admin-webhooks-empty = Недоставленных строк нет. Всё проходит.
admin-webhooks-col-client = Клиент
admin-webhooks-col-event = Событие
admin-webhooks-col-attempts = Попытки
admin-webhooks-col-age = Возраст
admin-webhooks-col-actions = Действия
admin-webhooks-deleted = (удалено)
admin-webhooks-action-view = Просмотр
admin-webhooks-action-requeue = В очередь заново

# Сведения о веб-хуке (webhook_show.html)
admin-webhook-back = ← Назад к веб-хукам
admin-webhook-heading = Недоставленный веб-хук
admin-webhook-action-requeue = В очередь заново
admin-webhook-action-discard = Отклонить
admin-webhook-section-delivery = Доставка
admin-webhook-field-client = Клиент
admin-webhook-deleted = (удалено)
admin-webhook-field-state = Состояние
admin-webhook-field-url = URL
admin-webhook-field-attempts = Попытки
admin-webhook-field-created = Создан
admin-webhook-field-next-attempt = Следующая попытка
admin-webhook-section-last-error = Последняя ошибка
admin-webhook-section-payload = Подписанная полезная нагрузка

# Список учётных записей POSIX (posix_list.html)
admin-posix-page-title = Учётные записи POSIX
admin-posix-subtitle = Личности Kratos, материализованные в учётные записи Linux (uid/gid + ключи SSH) для NSS-резолвера.
admin-posix-seats-label = Занято мест:
admin-posix-license-note = Коммерческая лицензия аутентификации Linux повышает лимит.
admin-posix-action-provision = Подготовить учётную запись
admin-posix-col-username = Имя пользователя
admin-posix-col-uid = UID
admin-posix-col-gid = GID
admin-posix-col-status = Статус
admin-posix-col-created = Создана
admin-posix-empty-prefix = Нет включённых учётных записей POSIX.
admin-posix-empty-link = Подготовьте одну
admin-posix-empty-suffix = из личности Kratos.
admin-posix-status-enabled = включена
admin-posix-status-disabled = отключена
admin-posix-action-manage = Управлять

# Сведения об учётной записи POSIX (posix_account.html)
admin-posix-action-disable = Отключить
admin-posix-action-enable = Включить
admin-posix-action-delete = Удалить
admin-posix-ssh-keys-heading = Ключи SSH
admin-posix-ssh-empty = Пока нет ключей SSH.
admin-posix-ssh-key-added-prefix = добавлен
admin-posix-ssh-action-remove = Удалить
admin-posix-ssh-field-public-key = Открытый ключ
admin-posix-ssh-field-comment = Комментарий (необязательно)
admin-posix-ssh-action-add = Добавить ключ
admin-posix-teams-heading = Команды
admin-posix-hosts-heading = Доступные хосты
admin-posix-back = ← Все учётные записи POSIX

# Новая учётная запись POSIX (posix_new.html)
admin-posix-new-page-title = Подготовить учётную запись POSIX
admin-posix-new-heading = Подготовить учётную запись POSIX
admin-posix-new-choose-identity = Выберите личность для подготовки.
admin-posix-new-action-select-user = Выбрать пользователя
admin-posix-new-or-enter-directly = Или введите напрямую
admin-posix-new-placeholder-id = UUID или почта
admin-posix-new-action-continue = Продолжить
admin-posix-new-provision-intro = Материализуйте личность Kratos в учётную запись Linux. uid/gid выделяется автоматически, и создаётся основная группа.
admin-posix-new-selected-prefix = Выбрано:
admin-posix-new-action-change = Изменить
admin-posix-new-field-username = Имя пользователя
admin-posix-new-username-hint = Предложено на основе почты; при желании измените. 1–32 символа, строчные, начиная с буквы или подчёркивания. Это становится именем входа POSIX.
admin-posix-new-field-shell = Командная оболочка входа
admin-posix-new-action-cancel = Отмена

# Список хостов (hosts_list.html)
admin-hosts-page-title = Хосты
admin-hosts-subtitle = Машины Linux, подключённые к POSIX/NSS-резолверу Forseti. Каждый хост аутентифицируется одноразовым секретом, который вы получаете при подключении.
admin-hosts-action-enroll = Подключить хост
admin-hosts-credential-heading = Учётные данные хоста (показаны один раз)
admin-hosts-credential-note-prefix = Формат:
admin-hosts-credential-note-suffix = . Настройте агент хоста с этими учётными данными сейчас. Мы не храним исходный секрет, только его SHA-256.
admin-hosts-col-hostname = Имя хоста
admin-hosts-col-teams = Команды
admin-hosts-col-force-mfa = Принудительный MFA
admin-hosts-col-enrolled = Подключён
admin-hosts-col-last-seen = Последняя активность
admin-hosts-empty-prefix = Нет подключённых хостов.
admin-hosts-empty-link = Подключите один
admin-hosts-empty-suffix = чтобы он мог разрешать учётные записи POSIX.
admin-hosts-status-mfa-pending = MFA (ожидает)
admin-hosts-mfa-pending-title = Записано, но пока не применяется; применение появится с интерактивным входом (PAM).
admin-hosts-action-edit = Изменить
admin-hosts-action-rotate = Сменить
admin-hosts-action-revoke = Отозвать

# Редактирование хоста (hosts_edit.html)
admin-hosts-edit-page-title = Изменить хост
admin-hosts-edit-intro = Обновите метку хоста, его флаг MFA и команды, к которым он привязан. Секрет здесь не показывается; смените его из списка хостов, если нужен новый.
admin-hosts-field-hostname = Имя хоста
admin-hosts-hostname-hint = Метка для ваших записей. Не обязательно совпадает с фактическим именем машины.
admin-hosts-field-org = Организация
admin-hosts-org-fixed-note = Организация хоста фиксируется при подключении и не может быть изменена здесь.
admin-hosts-field-allowed-teams = Разрешённые команды
admin-hosts-teams-empty = Пока нет команд. Этот хост разрешает любого участника организации. Привязка хоста к конкретным командам требует возможности «Организации».
admin-hosts-teams-hint = Ограничьте этот хост участниками выбранных команд. Не выбирайте ни одной, чтобы разрешить любого участника организации.
admin-hosts-field-force-mfa = Принудительный MFA на этом хосте
admin-hosts-force-mfa-hint = Записывается сейчас; применяется, когда появится интерактивный вход (PAM).
admin-hosts-action-cancel = Отмена

# Новый хост (hosts_new.html)
admin-hosts-new-heading = Подключить хост Linux
admin-hosts-new-intro-prefix = Одноразовый секрет показывается один раз на следующей странице. Настройте агент хоста с показанными учётными данными
admin-hosts-new-intro-suffix = которые он отображает.
admin-hosts-org-belongs-hint = Хост принадлежит этой организации. Фиксируется после подключения.
admin-hosts-new-teams-empty = Пока нет команд. Этот хост будет разрешать любого участника организации. Привязка хоста к конкретным командам требует возможности «Организации».
admin-hosts-new-teams-scope-hint = Ограничьте этот хост участниками выбранных команд. Применяются только команды выбранной организации; не выбирайте ни одной, чтобы разрешить любого участника организации.

# trusted_issuers.html
admin-trusted-issuers-page-title = Доверенные издатели
admin-trusted-issuers-subtitle = Издатели, подписанные утверждения которых грант JWT bearer обменивает на токены доступа.
admin-trusted-issuers-warning = Ключ доверенного издателя может выпускать токены доступа для субъекта записи в пределах её области действия через любой клиент с грантом JWT bearer. Запись для любого субъекта позволяет ключу выпускать токены для любого субъекта. sub токена — это sub утверждения в том виде, в каком он прислан; он не сверяется ни с какой учётной записью. Эти токены не относятся ни к сеансу, ни к согласию, поэтому смена пароля, удаление учётной записи или отзыв сеансов их не завершают. Они перестают действовать по истечении срока, не более 24 часов, или при удалении записи или клиента.
admin-trusted-issuers-action-add = Добавить доверенного издателя
admin-trusted-issuers-col-issuer = Издатель
admin-trusted-issuers-col-subject = Субъект
admin-trusted-issuers-col-kid = ID ключа
admin-trusted-issuers-col-scope = Область
admin-trusted-issuers-col-expires = Истекает
admin-trusted-issuers-col-added = Добавлен
admin-trusted-issuers-any-subject = Любой субъект
admin-trusted-issuers-expired = Истёк
admin-trusted-issuers-empty = Доверенных издателей нет.
admin-trusted-issuers-action-delete = Удалить
admin-trusted-issuers-new-heading = Добавить доверенного издателя
admin-trusted-issuers-field-issuer = Издатель
admin-trusted-issuers-issuer-hint = Сравнивается точно с claim iss утверждения.
admin-trusted-issuers-field-subject = Субъект
admin-trusted-issuers-subject-hint = Claim sub утверждения должен совпадать с этим значением. Он без изменений становится sub токена доступа и не ищется как учётная запись.
admin-trusted-issuers-field-any-subject = Любой субъект
admin-trusted-issuers-any-subject-hint = Оставьте субъект пустым. Тогда ключ сможет выпускать токены для любого субъекта в пределах области.
admin-trusted-issuers-field-jwk = Открытый ключ (JWK)
admin-trusted-issuers-jwk-hint = Один открытый JWK с kid: ключ RSA от 2048 бит или ключ EC P-256, с use sig или без use.
admin-trusted-issuers-field-scope = Разрешённая область
admin-trusted-issuers-scope-hint = Через пробел. Токен получает запрошенную часть этой области, которая есть и у клиента. openid, offline и offline_access не допускаются.
admin-trusted-issuers-field-days = Доверие на (дней)
admin-trusted-issuers-days-hint = От 1 до 365. По истечении срока запись перестаёт действовать, и выпущенные по ней токены тоже.
admin-trusted-issuers-error-issuer = Введите издателя без управляющих символов и пробелов в начале или конце, не длиннее 1024 символов.
admin-trusted-issuers-error-subject = Введите субъект или отметьте «любой субъект», но не то и другое.
admin-trusted-issuers-error-key = Ключ должен быть одним открытым JWK с kid: ключ RSA от 2048 бит или ключ EC P-256, с use sig или без use и, если указан, с alg RS256 или ES256.
admin-trusted-issuers-error-scope = Укажите хотя бы одну область: токены области через пробел, кроме openid, offline и offline_access.
admin-trusted-issuers-error-days = Введите число дней от 1 до 365.
admin-trusted-issuers-error-duplicate = У этого издателя уже есть запись для этого субъекта и ID ключа.
admin-trusted-issuers-error-own-issuer = Это собственный издатель Forseti. Его токены нельзя принимать как утверждения гранта.
admin-trusted-issuers-error-unavailable-title = Доверенные издатели недоступны
admin-trusted-issuers-error-unavailable-body = Не удалось загрузить или изменить доверенных издателей. Повторите попытку чуть позже.
admin-trusted-issuers-delete-title = Удалить этого доверенного издателя?
admin-trusted-issuers-delete-body = Утверждения, подписанные ключом { $kid } издателя { $issuer }, перестают действовать, а токены доступа, выпущенные по этой записи, сразу становятся неактивными при интроспекции. Серверы ресурсов, которые проверяют только подпись токена, принимают их до истечения срока.
admin-trusted-issuers-delete-submit = Удалить доверенного издателя

# Список SAML SSO (saml_list.html)
admin-saml-page-title = SAML SSO
admin-saml-subtitle = Корпоративные подключения SAML, по одному на организацию. Метаданные IdP и сертификаты хранятся в Jackson; Forseti хранит опорную строку и переключатель включения.
admin-saml-action-new = Новое подключение
admin-saml-grace-notice = Лицензия в льготном периоде. Подключения SAML доступны только для чтения, пока лицензия не будет продлена. Входы через SSO продолжают работать.
admin-saml-col-org = Организация
admin-saml-col-connection = Подключение
admin-saml-col-sso-url = URL SSO
admin-saml-col-enabled = Включено
admin-saml-empty-prefix = Пока нет подключений SAML.
admin-saml-empty-link = Создайте одно
admin-saml-empty-suffix = чтобы включить SSO для организации.
admin-saml-status-enabled = Включено
admin-saml-status-disabled = Отключено
admin-saml-action-disable = Отключить
admin-saml-action-enable = Включить
admin-saml-action-delete = Удалить
admin-saml-idp-values-heading = Значения для администратора IdP клиента
admin-saml-idp-values-intro = Передайте это тому, кто настраивает приложение SAML на стороне провайдера идентификации. Они одинаковы для каждого подключения.
admin-saml-idp-acs-url = URL ACS
admin-saml-idp-entity-id = ID сущности SP

# Пагинация аудита
admin-audit-range = Показано { $from }–{ $to } из { $total } строк.
admin-audit-page = Страница { $page }
admin-saml-entity-id-note-prefix = ID сущности следует настройке Jackson
admin-saml-entity-id-note-suffix = ; измените его там, если переопределяете значение по умолчанию.

# Новое подключение SAML SSO (saml_new.html)
admin-saml-new-page-title = Новое подключение SAML
admin-saml-new-intro = Подключите организацию к её провайдеру идентификации. Вставьте XML метаданных IdP или укажите URL метаданных, который Jackson получит сам: ровно одно из двух.
admin-saml-new-field-org = Организация
admin-saml-new-org-hint = Одно подключение на организацию.
admin-saml-new-field-name = Имя подключения
admin-saml-new-name-hint = Только для ваших записей; участники этого никогда не видят.
admin-saml-new-field-metadata-url = URL метаданных
admin-saml-new-metadata-url-hint = Оставьте пустым при вставке необработанного XML ниже.
admin-saml-new-metadata-url-https-note = Forseti сам загружает метаданные по URL: только HTTPS и только публичный хост. Для метаданных IdP по обычному HTTP или с внутреннего хоста вставьте XML ниже.
admin-saml-new-field-metadata-xml = XML метаданных
admin-saml-new-metadata-xml-hint = Оставьте пустым при использовании URL метаданных выше.
admin-saml-new-action-create = Создать подключение
admin-saml-new-action-cancel = Отмена

# Разбиение строк со встроенным кодом (пункт 8: 2+ элемента кода в строке)

# client_form.html - подсказка по типам ответа (code: code, token)
admin-client-field-response-types-hint-part1 = Через запятую, например
admin-client-field-response-types-hint-part2 = (код авторизации) или
admin-client-field-response-types-hint-part3 = (учётные данные клиента).

# client_form.html - подсказка по аудитории (code: audience=<value>)
admin-client-field-audience-hint-part1 = По одному на строку. Клиент может запрашивать только зарегистрированные здесь значения аудитории. Клиенты передают
admin-client-field-audience-hint-part2 = в запросе авторизации.

# client_form.html - подсказка по PKCE (code: hydra.yml, oauth2.pkce.enforced_for_public_clients)
admin-client-field-pkce-hint-part1 = Глобальное применение задаётся в
admin-client-field-pkce-hint-part2 = (
admin-client-field-pkce-hint-part3 = ). Этот флаг отражает намерение оператора.
admin-client-field-pkce-hint-native = Публичным клиентам (метод аутентификации none на эндпоинте токенов) PKCE нужен всегда. Этот флаг отражает намерение оператора.

# client_form.html + client_show.html - подсказка по веб-хуку (code: account-purged, /.well-known/webhook-jwks.json)
admin-client-field-webhook-hint-part1 = Когда пользователь сам удаляет аккаунт, Forseti отправляет сюда POST с токеном события безопасности RFC 8417 (RISC
admin-client-field-webhook-hint-part2 = ). Оставьте пустым, чтобы отказаться. Получатели проверяют JWS по JWKS Forseti на
admin-client-field-webhook-hint-part3 = .

# client_show.html - описание недокументированных областей доступа (code: [oauth.scope_descriptions], config.toml)
admin-client-undoc-scopes-desc-part1 = Эти области доступа зарегистрированы для этого клиента, но не имеют записи под
admin-client-undoc-scopes-desc-part2 = в
admin-client-undoc-scopes-desc-part3 = . Экран согласия использует для них исходное имя области доступа.

# client_show.html - ошибка обнаружения (code: <hydra-public-url>/…)
admin-client-discovery-error-part1 = Не удалось получить конечную точку обнаружения Hydra, поэтому издатель и конечные точки скрыты, чтобы не показать неверное значение. Получите их сами с
admin-client-discovery-error-part2 = .

# client_show.html - вступление раздела редактирования (code: PUT /admin/clients/<id>)
admin-client-edit-intro-part1 = Обновите поля клиента ниже. Изменения отправляются через
admin-client-edit-intro-part2 = Hydra; несвязанные поля сохраняются.
admin-client-edit-intro-native = Обновите поля клиента ниже; несвязанные поля сохраняются.

# client_type_picker.html - описание популярных приложений (code: YOUR_DOMAIN, PROVIDER_NAME)
admin-client-type-popular-desc-part1 = Заполнено заранее для известного приложения. URL используют заполнители
admin-client-type-popular-desc-part2 = (а иногда
admin-client-type-popular-desc-part3 = ). Замените их значениями вашего приложения после перехода к форме.

# posix_account.html - абзац о ключах SSH (code: AuthorizedKeysCommand, ssh, authorized_keys, forseti-unix)
admin-posix-ssh-keys-desc-part1 = Добавленные здесь открытые ключи передаются в sshd устройства (
admin-posix-ssh-keys-desc-part2 = ), чтобы этот пользователь мог
admin-posix-ssh-keys-desc-part3 = входить со своим ключом, без отдельного файла
admin-posix-ssh-keys-desc-part4 = на каждом хосте. Требует хука sshd на хосте (настраивается автоматически сервисом Guix
admin-posix-ssh-keys-desc-part5 = ; ручная настройка sshd на других дистрибутивах). Не используется для входа через консоль / PAM.

# posix_new.html - подсказка по оболочке (code: /bin/sh, /bin/bash)
admin-posix-new-shell-hint-part1 = Должна существовать на устройстве(ах), обслуживающем эту учётную запись;
admin-posix-new-shell-hint-part2 = — безопасное межплатформенное значение по умолчанию (в Guix нет
admin-posix-new-shell-hint-part3 = ). Домашний каталог образуется из домашнего префикса + имени пользователя.

# saml_list.html - блок «не настроено» (code: [saml], config.toml, docs/operator-guide.md)
admin-saml-not-configured-part1 = не настроен
admin-saml-not-configured-part2 = добавьте настройки моста Jackson в
admin-saml-not-configured-part3 = чтобы включить SAML SSO. См.
admin-saml-not-configured-part4 = .

# Всплывающие сообщения администратора (показываются как баннер после перенаправления)
flash-identity-disabled = Личность отключена.
flash-identity-disabled-linux = Личность отключена. Её учётная запись Linux тоже отключена.
flash-identity-disabled-linux-failed = Личность отключена. Не удалось отключить её учётную запись Linux. Отключите её в разделе «Учётные записи POSIX».
flash-identity-enabled = Личность включена.
flash-identity-enabled-linux = Личность включена. Её учётная запись Linux остаётся отключённой, потому что включение занимает место. Включите её в разделе «Учётные записи POSIX».
flash-identity-second-factors-reset = 2FA сброшена.
flash-identity-second-factors-none = У этой личности нет 2FA для сброса.
flash-identity-password-removed = Пароль удалён.
flash-identity-password-none = У этой личности нет пароля для удаления.
flash-session-revoked = Сеанс отозван.
flash-client-create-failed = Не удалось создать клиента: { $error }
flash-client-token-lifespans-rejected = Строка времени жизни токенов отклонена: { $error }. Укажите field=value с известным полем, каждое поле один раз.
flash-client-account-deletion-url-rejected = URL удаления аккаунта отклонён: { $error }
flash-client-secret-stage-failed = Клиент создан, но не удалось подготовить секрет для одноразового показа. Смените секрет, чтобы получить новое значение.
