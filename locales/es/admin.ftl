# Banner de administración (admin_shell.html)
admin-banner-label = ADMINISTRACIÓN
admin-banner-body = Se encuentra en una superficie con privilegios. Todas las acciones aquí quedan registradas en la auditoría.

# Encabezado de la barra lateral de navegación de administración (admin_nav.html)
admin-nav-heading = Administración
admin-nav-subtitle = Herramientas de operador

# Encabezados de sección de la navegación de administración
admin-nav-section-system = Sistema
admin-nav-section-access = Acceso
admin-nav-section-linux = Linux

# Etiquetas de los elementos de navegación de administración
admin-nav-status = Estado
admin-nav-configuration = Configuración
admin-nav-audit = Auditoría
admin-nav-webhooks = Webhooks
admin-nav-license = Licencia
admin-nav-identities = Identidades
admin-nav-sessions = Sesiones
admin-nav-clients = Clientes OAuth2
admin-nav-resources = Recursos
admin-nav-trusted-issuers = Emisores de confianza
admin-nav-saml = SSO SAML
admin-nav-hosts = Hosts
admin-nav-accounts = Cuentas

# Lista de identidades (identities_list.html)
admin-identities-page-title = Identidades
admin-identities-subtitle = Identidades gestionadas por Kratos y su estado.
admin-identities-search-placeholder = Buscar por ID o correo electrónico
admin-identities-search-button = Buscar
admin-identities-col-email = Correo electrónico
admin-identities-col-state = Estado
admin-identities-col-created = Creada
admin-identities-empty = No se encontraron identidades.
admin-identities-prev = Volver al inicio
admin-identities-next = Página siguiente

# Detalle de identidad (identity_show.html)
admin-identity-status-active = activa
admin-identity-recovery-code-heading = Código de recuperación (mostrado una sola vez)
admin-identity-recovery-link-heading = Enlace de recuperación
admin-identity-recovery-note = Compártalo con el usuario a través de un canal de confianza. No se volverá a mostrar.
admin-identity-section-actions = Acciones
admin-identity-action-generate-recovery = Generar código de recuperación
admin-identity-action-disable = Desactivar
admin-identity-action-enable = Activar
admin-identity-action-delete = Eliminar
admin-identity-action-reset-second-factors = Restablecer 2FA
dialog-reset-second-factors-failed-title = Error al restablecer el 2FA
dialog-reset-second-factors-body-native = Esto elimina la aplicación de autenticación, las llaves de seguridad y los códigos de recuperación de la identidad. Los passkeys se conservan, al igual que las sesiones de navegador que superaron un segundo factor; las demás se cierran. El usuario inicia sesión sin segundo factor hasta que vuelva a configurar el 2FA.
dialog-reset-second-factors-body-kratos = Esto elimina la aplicación de autenticación, las llaves de seguridad y los códigos de recuperación de la identidad. Los passkeys se conservan. Se cierran todas las sesiones de navegador de la identidad. El usuario inicia sesión sin segundo factor hasta que vuelva a configurar el 2FA.
admin-identity-action-remove-password = Eliminar contraseña
dialog-remove-password-failed-title = Error al eliminar la contraseña
dialog-remove-password-body-native = Esto elimina la contraseña de la identidad. Se cierran todas las sesiones de navegador de la identidad, se revocan su inicio de sesión OAuth y los permisos de aplicaciones, y el usuario recibe un correo sobre el cambio. Si la contraseña era el único método de inicio de sesión, el usuario establece una nueva mediante la recuperación de la cuenta.
dialog-remove-password-body-kratos = Esto elimina la contraseña de la identidad. Se cierran todas las sesiones de navegador de la identidad y se revocan su inicio de sesión OAuth y los permisos de aplicaciones. Kratos lo rechaza cuando la contraseña es el único método de inicio de sesión; las sesiones de navegador se cierran en cualquier caso.
dialog-identity-disable-body = La identidad ya no podrá iniciar sesión. Se revocan su inicio de sesión OAuth, los permisos de aplicaciones y las sesiones de navegador de Forseti. Si tiene una cuenta Linux, esa cuenta se desactiva; una sesión SSH abierta sigue abierta. Volver a activar la identidad no restaura nada de esto.
admin-identity-section-traits = Traits
admin-identity-section-addresses = Direcciones verificables
admin-identity-addresses-empty = Esta identidad no tiene direcciones verificables.
admin-identity-status-verified = verificada
admin-identity-status-pending = pendiente
admin-identity-section-credentials = Credenciales
admin-identity-credentials-empty = No hay credenciales configuradas.
admin-identity-section-sessions = Sesiones recientes
admin-identity-sessions-empty = Sin historial de sesiones.
admin-identity-action-revoke-session = Revocar sesión

# Selector de identidad (identity_picker.html)
admin-identity-picker-page-title = Seleccionar usuario
admin-identity-picker-subtitle = Elija una identidad para continuar.
admin-identity-picker-invalid-return = Destino de retorno no válido.
admin-identity-picker-search-placeholder = Buscar por ID o correo electrónico
admin-identity-picker-search-button = Buscar
admin-identity-picker-col-email = Correo electrónico
admin-identity-picker-col-state = Estado
admin-identity-picker-col-created = Creada
admin-identity-picker-empty = No se encontraron identidades.
admin-identity-picker-action-select = Seleccionar
admin-identity-picker-prev = Volver al inicio
admin-identity-picker-next = Página siguiente

# Lista de sesiones (sessions_list.html)
admin-sessions-page-title = Sesiones
admin-sessions-subtitle = Todas las sesiones conocidas por Kratos, en todas las identidades.
admin-sessions-filter-active-only = Solo sesiones activas
admin-sessions-col-identity = Identidad
admin-sessions-col-authenticated = Autenticada
admin-sessions-col-expires = Expira
admin-sessions-col-device = Dispositivo
admin-sessions-empty = No hay sesiones para mostrar.
admin-sessions-action-revoke = Revocar
admin-sessions-prev = Volver al inicio
admin-sessions-next = Página siguiente

# Diálogo de confirmación genérico (confirm.html)
admin-confirm-cancel = Cancelar

# Página de acceso denegado (forbidden.html)
admin-forbidden-back = Volver al panel

# Página de error de administración (error.html)
admin-error-back = Volver al estado de administración

# Lista de clientes (clients_list.html)
admin-clients-page-title = Clientes OAuth2
admin-clients-subtitle = Partes confiantes OAuth2 registradas.
admin-clients-action-new = Nuevo cliente
admin-clients-search-placeholder = Buscar por nombre o ID de cliente
admin-clients-filter-all-types = Todos los tipos
admin-clients-filter-all-verifications = Todos los estados de verificación
admin-clients-filter-verified = Verificados
admin-clients-filter-unverified = No verificados
admin-clients-search-button = Buscar
admin-clients-col-name = Nombre
admin-clients-col-type = Tipo
admin-clients-col-grants = Concesiones
admin-clients-col-created = Creado
admin-clients-badge-unverified-title = No revisado por un administrador
admin-clients-badge-self-registered = Autorregistrado
admin-clients-badge-self-registered-title = Registrado mediante /oauth2/register (RFC 7591)
admin-clients-badge-claim-org = Organización sin confirmar
admin-clients-badge-claim-org-title = Solicita groups u org. Ambos proceden de la organización Default hasta que un operador seleccione una.
admin-clients-empty = No hay clientes registrados.
admin-clients-prev = Volver al inicio
admin-clients-next = Página siguiente

# Insignias compartidas de cliente (clients_list.html, client_show.html)
admin-client-badge-verified = Verificado
admin-client-badge-unverified = No verificado
admin-client-badge-unverified-title = Un administrador no ha revisado este cliente. La pantalla de consentimiento advierte a los usuarios finales.

# Encabezados de página del formulario de cliente (client_form.html)
admin-client-form-title-new = Nuevo cliente
admin-client-form-title-edit = Editar cliente
admin-client-form-heading-new = Nuevo cliente OAuth2
admin-client-form-heading-edit = Editar cliente
admin-client-form-preset-note = Los valores predeterminados para este tipo ya están rellenados.
admin-client-form-preset-change = Cambiar tipo

# Campos de formulario compartidos (client_form.html, formulario de edición de client_show.html)
admin-client-field-name = Nombre del cliente
admin-client-field-grant-types = Tipos de concesión
admin-client-grant-auth-code-hint = (inicio de sesión iniciado por el usuario)
admin-client-grant-refresh-hint = (sesiones de larga duración)
admin-client-grant-client-creds-hint = (servicio a servicio)
admin-client-grant-device-hint = (dispositivos con entrada limitada)
admin-client-grant-jwt-bearer-hint = (aserción de un emisor de confianza)
admin-client-field-response-types = Tipos de respuesta
admin-client-field-scope = Scope
admin-client-field-scope-hint = Scopes OAuth2 separados por espacios.
admin-client-field-claim-org = Organización para los claims groups y org
admin-client-field-claim-org-hint = Los claims groups y org proceden solo de esta organización; quien no sea miembro no recibe grupos. Con todas las organizaciones, groups contiene slug-de-organización/slug-de-equipo y org sigue la organización activa del usuario.
admin-client-field-claim-org-sign-out = Al guardar una selección nueva, o confirmarla por primera vez, termina el acceso de la aplicación a todas las cuentas de usuario, y los usuarios tienen que volver a iniciar sesión. Una aplicación con sesión propia puede seguir conectada hasta que esa sesión termine.
admin-client-grants-outdated = Desde que se guardó la organización para los claims groups y org, no se ha cerrado la sesión de todos los usuarios de esta aplicación. Algunos pueden conservar claims de la organización anterior. Vuelva a guardar el cliente para terminar.
admin-client-claim-org-all = Todas las organizaciones (groups como slug-de-organización/slug-de-equipo)
admin-client-claim-org-unconfirmed = Sin confirmar (actúa como Default)
admin-client-claim-org-unknown = Organización desconocida
admin-client-field-redirect-uris = URI de redirección
admin-client-field-redirect-uris-hint = Una por línea (o separadas por comas).
admin-client-field-post-logout-uris = URI de redirección posteriores al cierre de sesión
admin-client-section-logout-fanout = Propagación de cierre de sesión OIDC
admin-client-section-logout-fanout-desc = Cuando el usuario finaliza su sesión a través de Forseti, el servidor de autorización notifica a los clientes en estas URI para que cada aplicación pueda borrar su sesión local. Deje en blanco para excluir a este cliente de la propagación.
admin-client-field-backchannel-uri = URI de cierre de sesión back-channel
admin-client-field-backchannel-uri-hint = El servidor de autorización envía por POST un token de cierre de sesión firmado a esta dirección (servidor a servidor). Normalmente solo tiene sentido para aplicaciones web renderizadas en el servidor y BFF.
admin-client-field-backchannel-sid-prefix = Requerir el claim
admin-client-field-backchannel-sid-suffix = en el token de cierre de sesión back-channel
admin-client-field-backchannel-sid-short = claim requerido
admin-client-field-frontchannel-uri = URI de cierre de sesión front-channel
admin-client-field-frontchannel-uri-hint = El servidor de autorización carga esta URL en un iframe durante el cierre de sesión para que cada aplicación pueda borrar sus cookies de sesión en el navegador.
admin-client-field-frontchannel-sid-prefix = Requerir los parámetros de consulta
admin-client-field-frontchannel-sid-middle = +
admin-client-field-frontchannel-sid-suffix = en el cierre de sesión front-channel
admin-client-field-frontchannel-sid-short = parámetros de consulta requeridos
admin-client-field-token-auth = Método de autenticación del endpoint de token
admin-client-token-auth-post-hint = (secreto en el cuerpo del POST)
admin-client-token-auth-basic-hint = (secreto en el encabezado Authorization)
admin-client-token-auth-none-hint = (cliente público, PKCE)
admin-client-token-auth-none-short = none (público + PKCE)
admin-client-field-id-token-alg = Algoritmo de firma de tokens
admin-client-token-auth-private-key-jwt-hint = (JWT firmado, sin secreto)
admin-client-field-jwks = Claves públicas (JWK Set)
admin-client-field-jwks-uri = URL del JWK Set
admin-client-field-jwks-hint = Para private_key_jwt: pega el JWK Set público del cliente o indica la URL https que lo sirve, no ambos. Claves RSA de 2048 bits o más, o claves EC P-256.
admin-client-field-jwks-hint-hydra = Para private_key_jwt: pega el JWK Set público del cliente. Claves RSA de 2048 bits o más, o claves EC P-256. Hydra comprueba las aserciones como RS256 salvo que el algoritmo de firma del cliente se haya fijado mediante la API de administración de Hydra. Un cliente cuya URL de JWK Set se fijó allí la conserva y no puede tener además claves aquí.
admin-client-field-request-uris = URI de request objects
admin-client-field-request-uris-hint = Una URL https por línea. El cliente solo puede enviar request_uri con una de ellas y firma sus request objects con las claves de arriba.
admin-client-field-token-lifespans = Duración de los tokens
admin-client-field-token-lifespans-hint = Un field=value por línea, por ejemplo client_credentials_grant_access_token_lifespan=10m. Los valores son duraciones como 1h o 30m; un campo omitido usa el valor predeterminado del servidor.
admin-client-field-audience = Lista de permitidos de audiencia
admin-client-field-audience-hint-short = Una por línea. Un cliente solo puede solicitar los valores de audiencia registrados aquí.
admin-client-field-require-pkce = Requerir PKCE (informativo)
admin-client-field-skip-consent = Cliente de confianza (omitir pantalla de consentimiento)
admin-client-field-skip-username-prompt = No pedir un nombre de usuario a los usuarios nuevos
admin-client-field-webhook-url = URL del webhook de eliminación de cuenta
admin-client-action-cancel = Cancelar

# Página de detalle del cliente (client_show.html)
admin-client-action-revoke-verification = Revocar verificación
admin-client-action-mark-verified = Marcar como verificado
admin-client-action-rotate-secret = Rotar secreto
admin-client-action-delete = Eliminar
admin-client-credentials-heading = Credenciales: mostradas una sola vez
admin-client-credentials-note = Cópielas ahora. No se volverán a mostrar; recargue para descartarlas. El ID de cliente y los endpoints de arriba no son secretos y permanecen visibles.
admin-client-credentials-secret-label = Secreto del cliente
admin-client-credentials-rat-label = Token de acceso de registro
admin-client-credentials-rat-note = Según RFC 7592: permite al cliente gestionar su propio registro (leer/actualizar/eliminar) a través de la API de registro dinámico de clientes de Hydra. No se puede volver a emitir, así que, en caso de duda, consérvelo.
admin-client-undoc-scopes-heading = Scopes no documentados
admin-client-section-logo = Logotipo de la pantalla de consentimiento
admin-client-logo-intro = Se muestra a los usuarios en la pantalla de consentimiento de esta aplicación. Se sube aquí en lugar de tomarse del logo_uri del cliente, de modo que la imagen se sirve desde este servidor y ninguna IP de usuario llega a la aplicación antes de que dé su consentimiento.
admin-client-logo-file = Archivo del logotipo
admin-client-logo-hint = PNG, JPEG o WebP, hasta 256 KB. Las imágenes cuadradas funcionan mejor.
admin-client-logo-remove = Eliminar el logotipo actual
admin-client-logo-save = Guardar logotipo
admin-client-section-connection = Detalles de conexión
admin-client-connection-intro = Pegue estos valores en la configuración del cliente OIDC/OAuth del lado de la aplicación.
admin-client-conn-client-id = ID de cliente
admin-client-conn-issuer = Emisor
admin-client-conn-discovery-url = URL de descubrimiento
admin-client-conn-auth-endpoint = Endpoint de autorización
admin-client-conn-token-endpoint = Endpoint de token
admin-client-conn-userinfo-endpoint = Endpoint de userinfo
admin-client-conn-jwks-uri = URI de JWKS
admin-client-conn-end-session-endpoint = Endpoint de fin de sesión
admin-client-section-config = Configuración
admin-client-config-sid-required = (sid requerido)
admin-client-config-iss-sid-required = (iss+sid requeridos)
admin-client-not-configured = no configurado
admin-client-audience-none = ninguna
admin-client-config-token-auth = Autenticación del endpoint de token
admin-client-config-require-pkce = Requerir PKCE
admin-client-bool-yes = sí
admin-client-bool-no = no
admin-client-config-trusted = De confianza (omitir consentimiento)
admin-client-config-created = Creado
admin-client-config-provenance-audience = Audiencia
admin-client-config-provenance-audience-note = (declarada por el llamador DCR)
admin-client-config-provenance-url = Usado en
admin-client-config-provenance-url-note = (observado por primera vez en el consentimiento)
admin-client-config-webhook = Webhook de eliminación de cuenta
admin-client-section-edit = Editar
admin-client-action-save = Guardar cambios
admin-client-action-back = Volver a la lista

# Selector de tipo de cliente (client_type_picker.html)
admin-client-type-page-title = Nuevo cliente
admin-client-type-heading = Nuevo cliente OAuth2
admin-client-type-subtitle = Elija el tipo de aplicación. La página siguiente es el mismo formulario, con los valores predeterminados correctos ya rellenados, para que no llegue por accidente a una combinación inválida.
admin-client-type-popular-heading = Aplicaciones conocidas
admin-client-type-action-cancel = Cancelar

# Resource registry list (resources_list.html)
admin-resources-page-title = Registro de recursos
admin-resources-subtitle = Servidores de recursos permitidos como audiencias del token de acceso. El consentimiento solo concede una audiencia que coincida con una fila habilitada aquí.
admin-resources-action-new = Registrar recurso
admin-resources-col-resource = Recurso
admin-resources-col-name = Nombre
admin-resources-col-org = Organización
admin-resources-col-corroboration = Corroboración
admin-resources-col-enabled = Habilitado
admin-resources-col-created = Creado
admin-resources-empty-prefix = No hay recursos registrados.
admin-resources-empty-link = Registra uno
admin-resources-empty-suffix = para permitirlo como audiencia del token de acceso.
admin-resources-corroboration-corroborated = Corroborado
admin-resources-corroboration-mismatch = Discrepancia
admin-resources-corroboration-unreachable = Inaccesible
admin-resources-corroboration-unchecked = Sin comprobar
admin-resources-status-enabled = Habilitado
admin-resources-status-disabled = Deshabilitado
admin-resources-action-enable = Habilitar
admin-resources-action-disable = Deshabilitar
admin-resources-action-recheck = Volver a comprobar
admin-resources-action-delete = Eliminar
admin-resources-corroboration-note = La corroboración es orientativa: Forseti obtiene el documento de metadatos RFC 9728 del recurso y comprueba que nombra este recurso y este emisor. Nunca bloquea el registro ni el consentimiento.

# Resource registry new (resource_new.html)
admin-resources-new-page-title = Registrar recurso
admin-resources-new-heading = Registrar un recurso
admin-resources-new-subtitle = Los recursos registrados pueden concederse como audiencias del token de acceso. Los clientes siguen teniendo que solicitarlas y el usuario sigue teniendo que consentir.
admin-resources-new-field-resource = Recurso
admin-resources-new-field-resource-hint = Una URI absoluta (canonicalizada: se eliminan la barra final y el fragmento), o un identificador literal no URI para audiencias heredadas, comparado exactamente como se introduce.
admin-resources-new-field-name = Nombre visible
admin-resources-new-field-name-hint = Solo para esta lista; por defecto es el identificador del recurso.
admin-resources-field-claims = Claims del token de acceso
admin-resources-field-claims-hint = Claves de los metadatos de administrador del usuario que se incluyen en los tokens de acceso de este recurso, separadas por espacios. La mayoría de los recursos no necesitan ninguna.
admin-resources-claims-none = Ninguno
admin-resources-action-edit-claims = Editar
admin-resources-claims-page-title = Claims del token de acceso
admin-resources-claims-subtitle = Los tokens de acceso cuya audiencia es este recurso llevan estas claves de los metadatos de administrador del usuario, si están definidas. Hydra sube un claim al nivel superior del token solo si figura en oauth2.allowed_top_level_claims; si no, queda bajo ext.
admin-resources-claims-action-save = Guardar claims
admin-resources-self-service-badge = Autoservicio
admin-resources-self-service-heading = Autoservicio
admin-resources-self-service-subtitle = Los usuarios definen el valor de un claim en su página de configuración tras iniciar sesión en un emisor OIDC externo, lo que demuestra que el valor les pertenece. Deje todos los campos vacíos para desactivar el autoservicio.
admin-resources-self-service-field-claim = Claim
admin-resources-self-service-field-claim-hint = Uno de los claims del token de acceso de arriba. Ningún otro recurso puede incluirlo.
admin-resources-self-service-field-issuer = URL del emisor
admin-resources-self-service-field-issuer-hint = Exactamente como lo indica el documento de descubrimiento del emisor, carácter por carácter, con o sin barra final. El de Forgejo no la lleva.
admin-resources-self-service-field-client-id = ID de cliente
admin-resources-self-service-field-client-id-hint = Un cliente OAuth público en el emisor, con PKCE y la URI de redirección /settings/resource-claims/callback de este Forseti.
admin-resources-self-service-field-template = Plantilla de valor
admin-resources-self-service-field-template-hint = Letras, dígitos, '_', '.', ':' y '-', con exactamente un {"{sub}"} (el sujeto en el emisor) y como máximo un {"{uuid}"} (introducido por el usuario). Forgejo: u:{"{sub}"}:{"{uuid}"}
admin-resources-self-service-field-id-token-alg = Algoritmo del ID token
admin-resources-self-service-field-id-token-alg-hint = Opcional. El id_token_signed_response_alg del emisor: solo se acepta este algoritmo. Vacío acepta RS256, RS384, RS512, PS256, PS384, PS512 y ES384; ES256 solo se acepta si se indica aquí.
admin-resources-new-field-org = Organización
admin-resources-new-org-hint = La organización propietaria de este recurso.
admin-resources-new-org-pinned-part1 = Se registrará en
admin-resources-new-org-pinned-part2 = ; el host del recurso debe ser uno de sus dominios verificados.
admin-resources-new-action-submit = Registrar
admin-resources-new-action-cancel = Cancelar

# Página de estado (status.html)
admin-status-page-title = Estado
admin-status-heading = Estado del sistema
admin-status-subtitle = Estado en tiempo real de los componentes del IdP, la cola de Courier y las versiones de compilación.
admin-status-issuer-label = Emisor
admin-status-issuer-config-link = Ver configuración →
admin-status-warning-db-label = Base de datos
admin-status-warning-db-body = sqlite con una implementación de aspecto productivo. Las configuraciones multiinstancia corromperán la base de datos. Cambie a Postgres para alta disponibilidad.
admin-status-warning-webhook-label = Propagación de webhooks
admin-status-dead-webhook-count =
    { $count ->
        [one] { $count } fila de webhook de eliminación de cuenta fallida
       *[other] { $count } filas de webhook de eliminación de cuenta fallidas
    }
admin-status-dead-webhook-middle = (los receptores no están siendo notificados).
admin-status-dead-webhook-open = Abrir /admin/webhooks
admin-status-dead-webhook-action = para reencolarlas o descartarlas.
admin-status-section-services = Servicios
admin-status-col-service = Servicio
admin-status-col-state = Estado
admin-status-col-detail = Detalle
admin-status-state-up = activo
admin-status-state-down = inactivo
admin-status-section-courier = Cola de Courier
admin-status-courier-pending = Pendientes (en cola)
admin-status-courier-failed = Fallidos (abandonados)
admin-status-courier-last-webhook = Último webhook de auditoría
admin-status-courier-never = nunca
admin-status-section-audit = Auditoría
admin-status-audit-write-failures = Errores de escritura de auditoría (desde el arranque)
admin-status-audit-write-failures-note-prefix = Las filas se pueden recuperar de las líneas estructuradas
admin-status-audit-write-failures-note-suffix = de stderr que Forseti emitió en el momento del error.
admin-status-audit-webhook-rejected = Webhooks de auditoría rechazados (desde el arranque)
admin-status-audit-webhook-rejected-note-prefix = Payloads malformados o acciones desconocidas, probablemente una discrepancia de hook/configuración de Kratos. Revise los
admin-status-audit-webhook-rejected-note-suffix = registros de advertencia.
admin-status-audit-freshness = Anomalías de frescura de webhooks de auditoría (desde el arranque)
admin-status-audit-freshness-note = Payloads marcados como obsoletos o con fecha futura, normalmente por un flujo lento o desfase de reloj. Las filas se siguen registrando y marcando.
admin-status-audit-webhook-accept-list = Entradas de la lista de aceptación del webhook de auditoría
admin-status-audit-webhook-last-matched = Última entrada coincidente del webhook de auditoría
admin-status-audit-webhook-last-matched-none = ninguna desde el arranque
admin-status-section-license = Licencia
admin-status-license-oss-prefix = Implementación de nivel OSS.
admin-status-license-oss-link = Active una licencia
admin-status-license-oss-suffix = para desbloquear las funciones premium.
admin-status-section-build = Versiones de compilación
admin-status-build-forseti = Forseti
admin-status-build-kratos = Kratos
admin-status-build-hydra = Hydra
admin-status-build-database = Base de datos

# Página de configuración (configuration.html)
admin-config-page-title = Configuración
admin-config-subtitle = Cómo está configurado este proveedor de identidad: endpoints y capacidades OIDC, claves de firma y esquemas de identidad de Kratos.
admin-config-discovery-warning-label = Descubrimiento OIDC
admin-config-discovery-warning-body = No se pudo acceder al documento de descubrimiento de Hydra. Los endpoints y las capacidades permanecen ocultos hasta que vuelva a estar accesible.
admin-config-section-oidc = Endpoints OIDC
admin-config-field-issuer = Emisor
admin-config-field-discovery-url = URL de descubrimiento
admin-config-field-authorization = Autorización
admin-config-field-token = Token
admin-config-field-userinfo = Userinfo
admin-config-field-jwks = JWKS
admin-config-field-end-session = Fin de sesión
admin-config-field-registration = Registro (DCR)
admin-config-field-revocation = Revocación
admin-config-section-capabilities = Capacidades
admin-config-cap-scopes = Scopes
admin-config-cap-grant-types = Tipos de concesión
admin-config-cap-response-types = Tipos de respuesta
admin-config-cap-token-auth-methods = Métodos de autenticación del endpoint de token
admin-config-cap-pkce-methods = Métodos PKCE
admin-config-cap-id-token-signing-algs = Algoritmos de firma del token de ID
admin-config-cap-subject-types = Tipos de sujeto
admin-config-cap-backchannel-logout = Cierre de sesión back-channel
admin-config-cap-frontchannel-logout = Cierre de sesión front-channel
admin-config-cap-yes = Sí
admin-config-cap-no = No
admin-config-section-signing-keys = Claves de firma (JWKS)
admin-config-signing-keys-unavailable = No disponible: no se pudieron obtener las claves públicas de Hydra.
admin-config-signing-keys-empty = Hydra no anunció ninguna clave de firma.
admin-config-col-key-id = ID de clave
admin-config-col-alg = Alg
admin-config-col-type = Tipo
admin-config-col-use = Uso
admin-config-section-schemas = Esquemas de identidad de Kratos
admin-config-schemas-unavailable = No disponible: no se pudieron obtener los esquemas de identidad de Kratos.
admin-config-schemas-empty = No hay esquemas de identidad registrados.

# Lista de auditoría (audit.html)
admin-audit-page-title = Auditoría
admin-audit-subtitle = Registro de eventos de solo anexado. Registra las acciones de administración del lado de Forseti, las concesiones OAuth, los cambios de sesión y las finalizaciones de flujos de Kratos entregadas por webhook. La retención la configura el operador (`[audit].audit_retention_days`); la depuración es un subcomando de CLI, no automática.
admin-audit-filter-email = El correo electrónico contiene
admin-audit-filter-action = Prefijo de acción
admin-audit-filter-severity = Gravedad
admin-audit-filter-since = Desde
admin-audit-severity-any = Cualquiera
admin-audit-severity-info = Info
admin-audit-severity-warning = Advertencia
admin-audit-severity-error = Error
admin-audit-severity-critical = Crítico
admin-audit-filter-button = Filtrar
admin-audit-col-target = Objetivo
admin-audit-col-severity = Gravedad
admin-audit-col-when = Cuándo
admin-audit-col-actor = Actor
admin-audit-col-action = Acción
admin-audit-col-actions = Acciones
admin-audit-empty = Ningún evento coincide con los filtros actuales.
admin-audit-badge-critical = crítico
admin-audit-badge-error = error
admin-audit-badge-warning = advertencia
admin-audit-action-view = Ver
admin-audit-prev = ‹ Anterior
admin-audit-next = Siguiente ›

# Detalle de auditoría (audit_show.html)
admin-audit-back = ← Volver a la auditoría
admin-audit-show-section-event = Evento
admin-audit-show-outcome = Resultado
admin-audit-show-success = éxito
admin-audit-show-failure = fallo
admin-audit-show-section-actor = Actor
admin-audit-show-field-kind = Tipo
admin-audit-show-field-email = Correo electrónico
admin-audit-show-none = ninguno
admin-audit-show-field-identity-id = ID de identidad
admin-audit-show-section-target = Objetivo
admin-audit-show-field-label = Etiqueta
admin-audit-show-deleted = (eliminado)
admin-audit-show-field-target-id = ID del objetivo
admin-audit-show-section-metadata = Metadatos
admin-audit-show-section-request-context = Contexto de la solicitud
admin-audit-show-field-ip-hash = Hash de IP
admin-audit-show-field-user-agent = Agente de usuario
admin-audit-show-field-request-id = ID de solicitud
admin-audit-show-field-org-id = ID de organización

# Lista de webhooks (webhooks.html)
admin-webhooks-page-title = Webhooks
admin-webhooks-heading = Webhooks fallidos
admin-webhooks-subtitle = Notificaciones de eliminación de cuenta que agotaron los reintentos (12 intentos o 72 horas, lo que ocurra primero). Haga clic en una fila para ver el payload completo y el último error, o reencólela desde el resumen si sabe que el receptor vuelve a estar operativo.
admin-webhooks-empty = No hay filas fallidas. Todo se está entregando.
admin-webhooks-col-client = Cliente
admin-webhooks-col-event = Evento
admin-webhooks-col-attempts = Intentos
admin-webhooks-col-age = Antigüedad
admin-webhooks-col-actions = Acciones
admin-webhooks-deleted = (eliminado)
admin-webhooks-action-view = Ver
admin-webhooks-action-requeue = Reencolar

# Detalle de webhook (webhook_show.html)
admin-webhook-back = ← Volver a webhooks
admin-webhook-heading = Webhook fallido
admin-webhook-action-requeue = Reencolar
admin-webhook-action-discard = Descartar
admin-webhook-section-delivery = Entrega
admin-webhook-field-client = Cliente
admin-webhook-deleted = (eliminado)
admin-webhook-field-state = Estado
admin-webhook-field-url = URL
admin-webhook-field-attempts = Intentos
admin-webhook-field-created = Creado
admin-webhook-field-next-attempt = Próximo intento
admin-webhook-section-last-error = Último error
admin-webhook-section-payload = Payload firmado

# Lista de cuentas POSIX (posix_list.html)
admin-posix-page-title = Cuentas POSIX
admin-posix-subtitle = Identidades de Kratos materializadas en cuentas Linux (uid/gid + claves SSH) para el resolutor NSS.
admin-posix-seats-label = Plazas en uso:
admin-posix-license-note = Una licencia comercial de autenticación Linux aumenta el límite.
admin-posix-action-provision = Aprovisionar cuenta
admin-posix-col-username = Nombre de usuario
admin-posix-col-uid = UID
admin-posix-col-gid = GID
admin-posix-col-status = Estado
admin-posix-col-created = Creada
admin-posix-empty-prefix = No hay cuentas POSIX activas.
admin-posix-empty-link = Aprovisionar una
admin-posix-empty-suffix = a partir de una identidad de Kratos.
admin-posix-status-enabled = activada
admin-posix-status-disabled = desactivada
admin-posix-action-manage = Gestionar

# Detalle de cuenta POSIX (posix_account.html)
admin-posix-action-disable = Desactivar
admin-posix-action-enable = Activar
admin-posix-action-delete = Eliminar
admin-posix-ssh-keys-heading = Claves SSH
admin-posix-ssh-empty = Aún no hay claves SSH.
admin-posix-ssh-key-added-prefix = añadida
admin-posix-ssh-action-remove = Eliminar
admin-posix-ssh-field-public-key = Clave pública
admin-posix-ssh-field-comment = Comentario (opcional)
admin-posix-ssh-action-add = Añadir clave
admin-posix-teams-heading = Equipos
admin-posix-hosts-heading = Hosts accesibles
admin-posix-back = ← Todas las cuentas POSIX

# Nueva cuenta POSIX (posix_new.html)
admin-posix-new-page-title = Aprovisionar cuenta POSIX
admin-posix-new-heading = Aprovisionar una cuenta POSIX
admin-posix-new-choose-identity = Elija la identidad que se va a aprovisionar.
admin-posix-new-action-select-user = Seleccionar usuario
admin-posix-new-or-enter-directly = O introdúzcala directamente
admin-posix-new-placeholder-id = UUID o correo electrónico
admin-posix-new-action-continue = Continuar
admin-posix-new-provision-intro = Materialice una identidad de Kratos en una cuenta Linux. Se asigna automáticamente un uid/gid y se crea un grupo primario.
admin-posix-new-selected-prefix = Seleccionada:
admin-posix-new-action-change = Cambiar
admin-posix-new-field-username = Nombre de usuario
admin-posix-new-username-hint = Sugerido a partir del correo electrónico; edítelo si lo desea. 1–32 caracteres, minúsculas, empezando por una letra o guion bajo. Este será el nombre de inicio de sesión POSIX.
admin-posix-new-field-shell = Shell de inicio de sesión
admin-posix-new-action-cancel = Cancelar

# Lista de hosts (hosts_list.html)
admin-hosts-page-title = Hosts
admin-hosts-subtitle = Máquinas Linux inscritas en el resolutor POSIX/NSS de Forseti. Cada host se autentica con un secreto de un solo uso que se revela durante la inscripción.
admin-hosts-action-enroll = Inscribir host
admin-hosts-credential-heading = Credencial del host (mostrada una sola vez)
admin-hosts-credential-note-prefix = El formato es
admin-hosts-credential-note-suffix = . Configure ahora el agente del host con esta credencial. No almacenamos el secreto en bruto, solo su SHA-256.
admin-hosts-col-hostname = Nombre de host
admin-hosts-col-teams = Equipos
admin-hosts-col-force-mfa = Forzar MFA
admin-hosts-col-enrolled = Inscrito
admin-hosts-col-last-seen = Visto por última vez
admin-hosts-empty-prefix = No hay hosts inscritos.
admin-hosts-empty-link = Inscribir uno
admin-hosts-empty-suffix = para que pueda resolver cuentas POSIX.
admin-hosts-status-mfa-pending = MFA (pendiente)
admin-hosts-mfa-pending-title = Registrado pero aún no aplicado; la aplicación llega con el inicio de sesión interactivo (PAM).
admin-hosts-action-edit = Editar
admin-hosts-action-rotate = Rotar
admin-hosts-action-revoke = Revocar

# Editar host (hosts_edit.html)
admin-hosts-edit-page-title = Editar host
admin-hosts-edit-intro = Actualice la etiqueta del host, su indicador de MFA y los equipos a los que está restringido. El secreto no se muestra aquí; rótelo desde la lista de hosts si necesita uno nuevo.
admin-hosts-field-hostname = Nombre de host
admin-hosts-hostname-hint = Una etiqueta para sus registros. No tiene que coincidir con el nombre de host real de la máquina.
admin-hosts-field-org = Organización
admin-hosts-org-fixed-note = La organización de un host se fija en la inscripción y no se puede cambiar aquí.
admin-hosts-field-allowed-teams = Equipos permitidos
admin-hosts-teams-empty = Aún no existen equipos. Este host permite a cualquier miembro de la organización. Restringir un host a equipos específicos requiere la función de Organizaciones.
admin-hosts-teams-hint = Restrinja este host a los miembros de los equipos seleccionados. No seleccione ninguno para permitir a cualquier miembro de la organización.
admin-hosts-field-force-mfa = Forzar MFA en este host
admin-hosts-force-mfa-hint = Registrado ahora; se aplicará cuando llegue el inicio de sesión interactivo (PAM).
admin-hosts-action-cancel = Cancelar

# Nuevo host (hosts_new.html)
admin-hosts-new-heading = Inscribir un host Linux
admin-hosts-new-intro-prefix = En la página siguiente se revela una sola vez un secreto de un solo uso. Configure el agente del host con la credencial
admin-hosts-new-intro-suffix = que muestra.
admin-hosts-org-belongs-hint = El host pertenece a esta organización. Fijado tras la inscripción.
admin-hosts-new-teams-empty = Aún no existen equipos. Este host permitirá a cualquier miembro de la organización. Restringir un host a equipos específicos requiere la función de Organizaciones.
admin-hosts-new-teams-scope-hint = Restrinja este host a los miembros de los equipos seleccionados. Solo se aplican los equipos de la organización elegida; no seleccione ninguno para permitir a cualquier miembro de la organización.

# trusted_issuers.html
admin-trusted-issuers-page-title = Emisores de confianza
admin-trusted-issuers-subtitle = Emisores cuyas aserciones firmadas la concesión JWT bearer canjea por tokens de acceso.
admin-trusted-issuers-warning = La clave de un emisor de confianza puede emitir tokens de acceso para el sujeto de la fila, dentro del alcance de la fila, a través de cualquier cliente que tenga la concesión JWT bearer. Una fila de cualquier sujeto permite a la clave emitir tokens para cualquier sujeto. El sub del token es el sub de la aserción tal como se envió; no se comprueba contra ninguna cuenta. Estos tokens no pertenecen a ninguna sesión ni consentimiento, así que un cambio de contraseña, la eliminación de la cuenta o la revocación de sesiones no los terminan. Terminan al caducar, como mucho en 24 horas, o cuando se elimina la fila o el cliente.
admin-trusted-issuers-action-add = Añadir emisor de confianza
admin-trusted-issuers-col-issuer = Emisor
admin-trusted-issuers-col-subject = Sujeto
admin-trusted-issuers-col-kid = ID de clave
admin-trusted-issuers-col-scope = Alcance
admin-trusted-issuers-col-expires = Caduca
admin-trusted-issuers-col-added = Añadido
admin-trusted-issuers-any-subject = Cualquier sujeto
admin-trusted-issuers-expired = Caducado
admin-trusted-issuers-empty = No hay emisores de confianza.
admin-trusted-issuers-action-delete = Eliminar
admin-trusted-issuers-new-heading = Añadir un emisor de confianza
admin-trusted-issuers-field-issuer = Emisor
admin-trusted-issuers-issuer-hint = Se compara exactamente con el claim iss de la aserción.
admin-trusted-issuers-field-subject = Sujeto
admin-trusted-issuers-subject-hint = El claim sub de la aserción debe ser igual a este valor. Pasa tal cual a ser el sub del token de acceso y no se busca como cuenta.
admin-trusted-issuers-field-any-subject = Cualquier sujeto
admin-trusted-issuers-any-subject-hint = Deje el sujeto vacío. La clave podrá emitir tokens para cualquier sujeto dentro del alcance.
admin-trusted-issuers-field-jwk = Clave pública (JWK)
admin-trusted-issuers-jwk-hint = Un JWK público con kid: una clave RSA de al menos 2048 bits o una clave EC P-256, con use sig o sin use.
admin-trusted-issuers-field-scope = Alcance permitido
admin-trusted-issuers-scope-hint = Separado por espacios. Un token recibe la parte solicitada de este alcance que el cliente también tiene. openid, offline y offline_access no están permitidos.
admin-trusted-issuers-field-days = De confianza durante (días)
admin-trusted-issuers-days-hint = De 1 a 365. La fila deja de funcionar al caducar, y los tokens emitidos con ella terminan también entonces.
admin-trusted-issuers-error-issuer = Introduzca el emisor sin caracteres de control ni espacios al principio o al final, como máximo 1024 caracteres.
admin-trusted-issuers-error-subject = Introduzca un sujeto o marque cualquier sujeto, no ambos.
admin-trusted-issuers-error-key = La clave debe ser un único JWK público con kid: una clave RSA de al menos 2048 bits o una clave EC P-256, con use sig o sin use, y alg RS256 o ES256 si se indica.
admin-trusted-issuers-error-scope = Introduzca al menos un alcance, como tokens de alcance separados por espacios distintos de openid, offline y offline_access.
admin-trusted-issuers-error-days = Introduzca un número de días de 1 a 365.
admin-trusted-issuers-error-duplicate = Este emisor ya tiene una fila para este sujeto e ID de clave.
admin-trusted-issuers-error-own-issuer = Este es el propio emisor de Forseti. Sus tokens no se pueden aceptar como aserciones de concesión.
admin-trusted-issuers-error-unavailable-title = Emisores de confianza no disponibles
admin-trusted-issuers-error-unavailable-body = No se pudieron cargar ni modificar los emisores de confianza. Inténtelo de nuevo en un momento.
admin-trusted-issuers-delete-title = ¿Eliminar este emisor de confianza?
admin-trusted-issuers-delete-body = Las aserciones firmadas con la clave { $kid } de { $issuer } dejan de funcionar, y los tokens de acceso emitidos con esta fila aparecen inactivos en la introspección de inmediato. Los servidores de recursos que solo comprueban la firma del token los aceptan hasta que caducan.
admin-trusted-issuers-delete-submit = Eliminar emisor de confianza

# Lista de SSO SAML (saml_list.html)
admin-saml-page-title = SSO SAML
admin-saml-subtitle = Conexiones SAML empresariales, una por organización. Los metadatos y certificados del IdP residen en Jackson; Forseti conserva la fila ancla y el interruptor de activación.
admin-saml-action-new = Nueva conexión
admin-saml-grace-notice = Licencia en periodo de gracia. Las conexiones SAML son de solo lectura hasta que se renueve la licencia. Los inicios de sesión SSO siguen funcionando.
admin-saml-col-org = Organización
admin-saml-col-connection = Conexión
admin-saml-col-sso-url = URL de SSO
admin-saml-col-enabled = Activada
admin-saml-empty-prefix = Aún no hay conexiones SAML.
admin-saml-empty-link = Crear una
admin-saml-empty-suffix = para habilitar el SSO en una organización.
admin-saml-status-enabled = Activada
admin-saml-status-disabled = Desactivada
admin-saml-action-disable = Desactivar
admin-saml-action-enable = Activar
admin-saml-action-delete = Eliminar
admin-saml-idp-values-heading = Valores para el administrador del IdP del cliente
admin-saml-idp-values-intro = Entregue estos valores a quien configure la aplicación SAML del lado del proveedor de identidad. Son los mismos para cada conexión.
admin-saml-idp-acs-url = URL de ACS
admin-saml-idp-entity-id = ID de entidad del SP

# Paginación de auditoría
admin-audit-range = Mostrando { $from }–{ $to } de { $total } filas.
admin-audit-page = Página { $page }
admin-saml-entity-id-note-prefix = El ID de entidad sigue el ajuste
admin-saml-entity-id-note-suffix = de Jackson; cámbielo allí si anula el valor predeterminado.

# Nueva conexión SSO SAML (saml_new.html)
admin-saml-new-page-title = Nueva conexión SAML
admin-saml-new-intro = Conecte una organización con su proveedor de identidad. Pegue el XML de metadatos del IdP, o indique una URL de metadatos que Jackson obtiene por sí mismo: exactamente una de las dos opciones.
admin-saml-new-field-org = Organización
admin-saml-new-org-hint = Una conexión por organización.
admin-saml-new-field-name = Nombre de la conexión
admin-saml-new-name-hint = Solo para sus registros; los miembros nunca lo ven.
admin-saml-new-field-metadata-url = URL de metadatos
admin-saml-new-metadata-url-hint = Deje en blanco al pegar el XML en bruto abajo.
admin-saml-new-metadata-url-https-note = Forseti obtiene la URL por sí mismo: solo HTTPS y solo hosts públicos. Para metadatos de IdP en HTTP plano o internos, pegue el XML abajo en su lugar.
admin-saml-new-field-metadata-xml = XML de metadatos
admin-saml-new-metadata-xml-hint = Deje en blanco al usar una URL de metadatos arriba.
admin-saml-new-action-create = Crear conexión
admin-saml-new-action-cancel = Cancelar

# Divisiones de código en línea (punto 8: 2+ elementos de código por cadena)

# client_form.html - sugerencia de tipos de respuesta (code: code, token)
admin-client-field-response-types-hint-part1 = Separados por comas, p. ej.
admin-client-field-response-types-hint-part2 = (código de autorización) o
admin-client-field-response-types-hint-part3 = (client credentials).

# client_form.html - sugerencia de audiencia (code: audience=<value>)
admin-client-field-audience-hint-part1 = Una por línea. Un cliente solo puede solicitar los valores de audiencia registrados aquí. Los clientes pasan
admin-client-field-audience-hint-part2 = en la solicitud de autorización.

# client_form.html - sugerencia de PKCE (code: hydra.yml, oauth2.pkce.enforced_for_public_clients)
admin-client-field-pkce-hint-part1 = La aplicación global reside en
admin-client-field-pkce-hint-part2 = (
admin-client-field-pkce-hint-part3 = ). Este indicador refleja la intención del operador.
admin-client-field-pkce-hint-native = Los clientes públicos (método de autenticación none en el endpoint de token) siempre necesitan PKCE. Este indicador refleja la intención del operador.

# client_form.html + client_show.html - sugerencia de webhook (code: account-purged, /.well-known/webhook-jwks.json)
admin-client-field-webhook-hint-part1 = Cuando un usuario se autoelimina, Forseti envía por POST un Security Event Token de RFC 8417 (RISC
admin-client-field-webhook-hint-part2 = ) a esta dirección. Deje en blanco para excluirse. Los receptores verifican la JWS contra el JWKS de Forseti en
admin-client-field-webhook-hint-part3 = .

# client_show.html - descripción de scopes no documentados (code: [oauth.scope_descriptions], config.toml)
admin-client-undoc-scopes-desc-part1 = Estos scopes están registrados en este cliente pero no tienen entrada en
admin-client-undoc-scopes-desc-part2 = en
admin-client-undoc-scopes-desc-part3 = . La pantalla de consentimiento recurre para ellos al nombre de scope en bruto.

# client_show.html - error de descubrimiento (code: <hydra-public-url>/…)
admin-client-discovery-error-part1 = No se pudo acceder al endpoint de descubrimiento de Hydra, por lo que el emisor y los endpoints están ocultos para evitar mostrar un valor erróneo. Obténgalos usted mismo desde
admin-client-discovery-error-part2 = .

# client_show.html - introducción de la sección de edición (code: PUT /admin/clients/<id>)
admin-client-edit-intro-part1 = Actualice los campos del cliente a continuación. Los cambios se envían mediante el
admin-client-edit-intro-part2 = de Hydra; los campos no relacionados se conservan.
admin-client-edit-intro-native = Actualice los campos del cliente a continuación; los campos no relacionados se conservan.

# client_type_picker.html - descripción de aplicaciones conocidas (code: YOUR_DOMAIN, PROVIDER_NAME)
admin-client-type-popular-desc-part1 = Rellenado para una aplicación conocida. Las URL usan marcadores
admin-client-type-popular-desc-part2 = (y a veces
admin-client-type-popular-desc-part3 = ). Sustitúyalos por los valores de su aplicación tras llegar al formulario.

# posix_account.html - párrafo de claves SSH (code: AuthorizedKeysCommand, ssh, authorized_keys, forseti-unix)
admin-posix-ssh-keys-desc-part1 = Las claves públicas añadidas aquí se sirven al sshd del dispositivo (
admin-posix-ssh-keys-desc-part2 = ) para que este usuario pueda
admin-posix-ssh-keys-desc-part3 = con su clave, sin necesidad de un archivo
admin-posix-ssh-keys-desc-part4 = por host. Requiere el hook de sshd del host (configurado automáticamente por el servicio
admin-posix-ssh-keys-desc-part5 = de Guix; configuración manual de sshd en otras distribuciones). No se usa para el inicio de sesión de consola / PAM.

# posix_new.html - sugerencia de shell (code: /bin/sh, /bin/bash)
admin-posix-new-shell-hint-part1 = Debe existir en los dispositivos que sirven esta cuenta;
admin-posix-new-shell-hint-part2 = es el valor predeterminado seguro entre distribuciones (Guix no tiene
admin-posix-new-shell-hint-part3 = ). El directorio home se deriva del prefijo home + nombre de usuario.

# saml_list.html - bloque no-configurado (code: [saml], config.toml, docs/operator-guide.md)
admin-saml-not-configured-part1 = no está configurado
admin-saml-not-configured-part2 = añada los ajustes del puente Jackson a
admin-saml-not-configured-part3 = para habilitar el SSO SAML. Consulte
admin-saml-not-configured-part4 = .

# Mensajes flash de administración (mostrados como banner tras una redirección)
flash-identity-disabled = Identidad desactivada.
flash-identity-disabled-linux = Identidad desactivada. Su cuenta Linux también está desactivada.
flash-identity-disabled-linux-failed = Identidad desactivada. No se pudo desactivar su cuenta Linux. Desactívela en Cuentas POSIX.
flash-identity-enabled = Identidad activada.
flash-identity-enabled-linux = Identidad activada. Su cuenta Linux sigue desactivada, porque activarla ocupa una plaza. Actívela en Cuentas POSIX.
flash-identity-second-factors-reset = 2FA restablecido.
flash-identity-second-factors-none = Esta identidad no tiene 2FA que restablecer.
flash-identity-password-removed = Contraseña eliminada.
flash-identity-password-none = Esta identidad no tiene contraseña que eliminar.
flash-session-revoked = Sesión revocada.
flash-client-create-failed = No se pudo crear el cliente: { $error }
flash-client-token-lifespans-rejected = Línea de duración de tokens rechazada: { $error }. Usa field=value con un campo conocido, cada campo una sola vez.
flash-client-account-deletion-url-rejected = URL de eliminación de cuenta rechazada: { $error }
flash-client-secret-stage-failed = Cliente creado, pero no pudimos preparar el secreto para su visualización única. Rote el secreto para obtener un valor nuevo.
