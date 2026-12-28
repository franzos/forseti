settings-hub-title = Definições
settings-hub-subtitle = Faça a gestão das preferências da sua conta, das definições de segurança e das sessões ativas.
settings-hub-profile-title = Perfil
settings-hub-profile-desc = Atualize o seu endereço de e-mail e o nome a apresentar.
settings-hub-profile-link = Gerir perfil
settings-hub-password-title = Palavra-passe
settings-hub-password-desc = Altere a palavra-passe da sua conta.
settings-hub-password-link = Alterar palavra-passe
settings-hub-2fa-title = Autenticação de dois fatores
settings-hub-2fa-desc = Configure TOTP, códigos de recuperação e chaves de segurança.
settings-hub-2fa-link = Gerir 2FA
settings-hub-sessions-title = Sessões ativas
settings-hub-sessions-desc = Reveja os dispositivos com sessão iniciada na sua conta.
settings-hub-sessions-link = Ver sessões
settings-hub-apps-title = Aplicações autorizadas
settings-hub-apps-desc = Reveja e revogue as aplicações OAuth a que concedeu acesso.
settings-hub-apps-link = Gerir aplicações
settings-hub-providers-title = Fornecedores associados
settings-hub-providers-desc = Associe ou remova fornecedores de início de sessão de terceiros.
settings-hub-providers-link = Gerir fornecedores
settings-hub-account-title = Conta
settings-hub-account-desc = Alterações permanentes: eliminar a sua conta.
settings-hub-account-link = Zona de perigo
settings-nav-general = Geral
settings-nav-security = Segurança
settings-nav-connections = Ligações
settings-nav-overview = Visão geral
settings-nav-profile = Perfil
settings-nav-organization = Organização
settings-nav-password = Palavra-passe
settings-nav-2fa = 2FA
settings-nav-sessions = Sessões
settings-nav-offline = Início de sessão offline
settings-nav-authorized-apps = Aplicações autorizadas
settings-nav-linked-providers = Fornecedores associados
settings-nav-account = Conta

# Subpágina de perfil
settings-profile-heading = Perfil
settings-profile-subtitle = Atualize o seu endereço de e-mail e o nome a apresentar.
settings-profile-email-not-verified = Não verificado
settings-profile-email-send-verification = Enviar e-mail de verificação
settings-profile-public-heading = Perfil público
settings-profile-public-saved = Perfil guardado.
settings-profile-public-label-username = Nome de utilizador
settings-profile-username-heading = Nome de utilizador
settings-profile-username-saved = Nome de utilizador guardado.
settings-profile-username-save = Guardar nome de utilizador
settings-profile-username-hint = Letras, dígitos, pontos, sublinhados e hífenes. As aplicações que criam uma conta para si podem usá-lo como o seu nome de utilizador nessas aplicações. Deixe vazio e nenhum nome de utilizador é partilhado. Só o pode alterar de 30 em 30 dias, e um nome de utilizador que liberte não pode ser ocupado por mais ninguém.
settings-profile-public-label-bio = Biografia
settings-profile-public-label-location = Localização
settings-profile-public-label-pronouns = Pronomes
settings-profile-public-label-website = Site
settings-profile-public-label-avatar = URL do avatar
settings-profile-public-avatar-hint = Opcional. Deixe em branco para utilizar o identicon gerado automaticamente.
settings-profile-public-label-links = Ligações
settings-profile-public-save = Guardar perfil
settings-profile-back = Voltar às definições
settings-profile-language-label = Idioma preferido
settings-profile-language-help = Aplica-se em todos os seus dispositivos.

# Subpágina de palavra-passe
settings-password-heading = Palavra-passe
settings-password-subtitle = Altere a palavra-passe utilizada para iniciar sessão.
settings-password-back = Voltar às definições

# Subpágina de conta
settings-account-heading = Conta
settings-account-subtitle = Alterações permanentes à sua conta.
settings-account-delete-section-heading = Eliminar conta
settings-account-delete-body = Elimine definitivamente a sua conta. São removidos o seu início de sessão, as sessões, o 2FA e os códigos de recuperação, o perfil, os fornecedores associados, as chaves SSH, a conta POSIX, a frase de acesso offline, as associações a organizações e equipas, e os convites enviados para o seu e-mail. As aplicações que guardam uma cópia dos seus dados são instruídas a eliminá-la. Isto não pode ser anulado.
settings-account-delete-action = Eliminar a minha conta
settings-account-export-section-heading = Exportar os seus dados
settings-account-export-body = Descarregue tudo o que guardamos sobre si num único ficheiro JSON: a sua conta, endereços e métodos de início de sessão, sessões com detalhes dos dispositivos, registos de auditoria, aplicações autorizadas, pertenças a organizações e equipas, convites, perfil e histórico de nomes de utilizador, fornecedores associados, chaves SSH, conta POSIX, inícios de sessão em anfitriões e se existe uma frase-passe offline definida. Hashes de palavras-passe, tokens e outros segredos nunca são incluídos.
settings-account-export-action = Descarregar os meus dados

# Página de confirmação de eliminação de conta
settings-account-delete-page-title = Confirmar eliminação
settings-account-delete-confirm-heading = Eliminar a sua conta?
settings-account-delete-confirm-subtitle-prefix = Isto remove definitivamente
settings-account-delete-confirm-subtitle-suffix = e todas as sessões, códigos de recuperação e credenciais associados.
settings-account-delete-apps-heading = Estas aplicações serão informadas de que já não está presente
settings-account-delete-apps-note = As aplicações copiam os dados de que necessitam (perfil, definições) e mantêm-nos associados ao ID da sua conta. Notificamo-las através do webhook de eliminação que registaram para que possam limpar a sua cópia. Podemos notificá-las, mas não obrigá-las a eliminar.
settings-account-delete-no-apps = Nenhuma aplicação de terceiros tem cópias dos seus dados neste momento. Nada a notificar.
settings-account-delete-left-heading = O que mantemos
settings-account-delete-left-body = As entradas de auditoria que mencionam a sua conta ficam { $days } dias e são depois removidas. As organizações, equipas, hosts e domínios que criou mantêm-se, sem o seu nome. O seu nome de utilizador e os anteriores ficam reservados, sem ligação à sua conta, para que mais ninguém os possa usar. As aplicações mantêm o que têm até agirem sobre a notificação.
settings-account-delete-confirm-label = Para confirmar, escreva o seu e-mail abaixo:
settings-account-delete-confirm-placeholder = Escreva o seu e-mail para confirmar
settings-account-delete-confirm-submit = Sim, eliminar a minha conta
settings-account-delete-confirm-cancel = Cancelar

# Subpágina de acesso offline
settings-offline-heading = Início de sessão offline no host
settings-offline-subtitle = Defina uma frase-passe dedicada que lhe permite iniciar sessão no terminal de um host Linux inscrito quando este não consegue alcançar este servidor. É separada da palavra-passe da sua conta. Utilize algo de que se lembre mas que não reutilizaria.
settings-offline-status-set-prefix = Está definida uma frase-passe offline
settings-offline-status-set-word = definida
settings-offline-status-set-suffix = . Introduza uma nova abaixo para a alterar ou remova-a por completo.
settings-offline-status-unset = Ainda não está definida nenhuma frase-passe offline. Sem uma, não consegue iniciar sessão num host inscrito enquanto este estiver offline.
settings-offline-label-new-passphrase = Nova frase-passe offline
settings-offline-label-passphrase = Frase-passe offline
settings-offline-passphrase-hint = Pelo menos { $min_len } caracteres. Não reutilize a palavra-passe da sua conta.
settings-offline-action-change = Alterar frase-passe
settings-offline-action-set = Definir frase-passe
settings-offline-remove-heading = Remover acesso offline
settings-offline-remove-body = Elimine a sua frase-passe offline. Os hosts inscritos deixam de a ter na próxima sincronização e deixará de conseguir iniciar sessão neles enquanto estiverem offline.
settings-offline-action-remove = Remover frase-passe
settings-offline-back = Voltar às definições

# Transferência de palavra-passe (recuperação → definir nova palavra-passe)
settings-handoff-heading = Definir uma nova palavra-passe
settings-handoff-subtitle = Tem sessão iniciada através do código de recuperação. Escolha uma nova palavra-passe para concluir.
settings-handoff-countdown-label = Tempo restante para definir a sua nova palavra-passe:
settings-handoff-sign-out = Terminar sessão sem alterar

# Subpágina de 2FA
settings-2fa-heading = Autenticação de dois fatores
settings-2fa-subtitle = Reforce a sua conta com um segundo fator.
settings-2fa-no-recovery-warning-heading = Sem códigos de recuperação: corre o risco de ficar impedido de aceder
settings-2fa-no-recovery-warning-body = A autenticação de dois fatores está ativada, mas não tem códigos de recuperação. Se perder o seu autenticador ou a chave de segurança, os códigos de recuperação são a única forma de voltar a aceder à sua conta. Gere-os agora.
settings-2fa-no-recovery-warning-action = Gerar códigos
settings-2fa-totp-heading = Aplicação de autenticação (TOTP)
settings-2fa-totp-desc = Utilize uma aplicação como o 1Password, o Bitwarden, o Aegis ou o Authy para gerar códigos de 6 dígitos.
settings-2fa-totp-enabled = Ativada
settings-2fa-totp-scan-hint = Leia este código QR com a sua aplicação de autenticação ou introduza o segredo manualmente:
settings-2fa-totp-not-offered = A configuração de aplicação de autenticação não é atualmente disponibilizada pelo seu servidor.
settings-2fa-recovery-heading = Códigos de recuperação
settings-2fa-recovery-desc = Códigos de utilização única que lhe permitem iniciar sessão se perder o acesso ao seu autenticador.
settings-2fa-recovery-active = Ativos
settings-2fa-recovery-save-strong = Guarde-os agora.
settings-2fa-recovery-save-suffix = Guarde-os num local seguro. Um gestor de palavras-passe funciona bem.
settings-2fa-recovery-save-suffix-once = Não serão mostrados novamente. Guarde-os num local seguro. Um gestor de palavras-passe funciona bem.
settings-2fa-recovery-not-offered = Os códigos de recuperação não são atualmente disponibilizados pelo seu servidor.
settings-2fa-webauthn-heading = Chaves de segurança e chaves de acesso
settings-2fa-webauthn-desc = Utilize uma chave de hardware (YubiKey, Titan) ou uma chave de acesso de plataforma (Touch ID, Windows Hello) como segundo fator.
settings-2fa-webauthn-remove-fallback = Remover chave de segurança
settings-2fa-webauthn-not-enabled = O suporte a chaves de acesso não está ativado pelo seu administrador.
settings-2fa-back = Voltar às definições

# Subpágina de sessões
settings-sessions-heading = Sessões ativas
settings-sessions-subtitle = Dispositivos atualmente com sessão iniciada na sua conta. Revogue qualquer um que não reconheça.
settings-sessions-revoke-action = Terminar sessão
settings-sessions-revoke-others-heading = Terminar sessão em todos os outros dispositivos
settings-sessions-revoke-others-desc = Mantém esta sessão ativa e revoga todas as outras.
settings-sessions-revoke-others-action = Terminar as outras sessões
settings-sessions-back = Voltar às definições

# Subpágina de aplicações autorizadas
settings-apps-heading = Aplicações autorizadas
settings-apps-subtitle = Aplicações a que concedeu acesso à sua conta. Revogue qualquer uma que já não utilize. Terão de pedir permissão novamente na próxima vez que iniciar sessão.
settings-apps-empty = Ainda não foi concedido acesso à sua conta a nenhuma aplicação.
settings-apps-verified-label = Verificada
settings-apps-access-granted-prefix = Acesso concedido
settings-apps-revoke-action = Revogar acesso
settings-apps-back = Voltar às definições
settings-apps-reviewed-title = Analisada pelo seu administrador

# Restantes de 2FA
settings-2fa-qr-alt = Código QR TOTP

# Expiração da contagem decrescente da transferência de palavra-passe (renderizada em JS)
settings-handoff-expired-lead = A sua janela de recuperação expirou.
settings-handoff-expired-link = Começar de novo

# Subpágina de fornecedores associados
settings-providers-heading = Fornecedores associados
settings-providers-subtitle = Inicie sessão na sua conta utilizando um fornecedor de identidade de terceiros.
settings-providers-empty-heading = Nenhum fornecedor upstream configurado pelo seu administrador.
settings-providers-empty-desc = Contacte o seu administrador para ativar o Google, o GitHub ou outros fornecedores de início de sessão.
settings-providers-back = Voltar às definições
settings-providers-status-connected = Associado em { $date }
settings-providers-status-connected-plain = Associado
settings-providers-status-not-connected = Não associado
settings-providers-link = Associar
settings-providers-unlink = Dissociar
settings-providers-unlink-blocked = Este é o seu único método de início de sessão. Adicione uma palavra-passe ou chave de acesso antes de o poder dissociar.
settings-providers-confirm-unlink = Dissociar { $provider }? Deixará de poder iniciar sessão com este método.

# Divisões de código inline (item 8: 2+ elementos de código por string)

# settings_profile.html - descrição do perfil público (código: /users/{id}, profile, extended_profile)
settings-profile-public-desc-part1 = Visível para colegas de organização na sua
settings-profile-public-desc-part2 = e para as aplicações a que conceder os âmbitos OAuth
settings-profile-public-desc-part3 = ou
settings-profile-public-desc-part4 = . Deixe qualquer campo em branco para o ocultar.

# settings_profile.html - dica de ligações (código: Label|https://url)
settings-profile-links-hint-part1 = Uma por linha, no formato
settings-profile-links-hint-part2 = .

# Mensagens flash e corpos de erro inline definidos nos handlers em Rust.
flash-session-signed-out = Sessão terminada.
flash-session-signout-failed = Não foi possível terminar essa sessão.
flash-sessions-signed-out-others =
    { $count ->
        [one] Terminada { $count } outra sessão.
       *[other] Terminadas { $count } outras sessões.
    }
flash-sessions-signout-others-failed = Não foi possível terminar as outras sessões.
flash-app-access-revoked = Acesso revogado.
flash-app-access-revoke-failed = Não foi possível revogar o acesso a essa aplicação.
flash-offline-passphrase-saved = Frase-passe offline guardada. Os hosts inscritos irão obtê-la na próxima sincronização.
flash-offline-passphrase-save-failed = Não foi possível guardar a sua frase-passe offline. Tente novamente.
flash-offline-passphrase-too-short = A sua frase-passe offline deve ter pelo menos { $min_len } caracteres.
flash-offline-passphrase-removed = Frase-passe offline removida. Os hosts deixam de a ter na próxima sincronização.
flash-offline-passphrase-none = Não tem nenhuma frase-passe offline definida.
flash-offline-passphrase-remove-failed = Não foi possível remover a sua frase-passe offline. Tente novamente.
settings-profile-username-invalid = Esse nome de utilizador não é permitido. Use entre 2 e 39 letras, dígitos, pontos, sublinhados ou hífenes, começando e terminando com uma letra ou um dígito.
settings-profile-username-reserved = Esse nome de utilizador está reservado. Escolha outro.
settings-profile-username-taken = Esse nome de utilizador não está disponível.
settings-profile-username-cooldown = Só pode alterar o seu nome de utilizador de 30 em 30 dias.
settings-profile-url-invalid = O URL do site e do avatar devem ser URLs https:// válidos.
settings-profile-link-url-invalid = Cada URL de ligação deve ser um URL https:// válido.
settings-profile-too-long = Um campo do perfil é demasiado longo ou há mais de 10 ligações.
settings-save-failed = Não foi possível guardar as suas alterações. Tente novamente.

# Subpágina de contas de recursos
settings-nav-resource-claims = Contas de recursos
settings-claims-heading = Contas de recursos
settings-claims-subtitle = Associe a sua conta num serviço para que as aplicações que autorizar para ele possam agir aí em seu nome. Os clientes aplicam uma alteração da próxima vez que lhe pedirem autorização.
settings-claims-empty = Nenhum recurso oferece associação de contas.
settings-claims-status-set = Associada
settings-claims-status-unset = Não associada
settings-claims-value-label = Valor
settings-claims-value-hint = Copie o valor do serviço, no formato indicado.
settings-claims-start-action = Associar conta
settings-claims-replace-action = Associar novamente
settings-claims-remove-action = Remover
settings-claims-back = Voltar às definições
flash-claim-not-available = Esse recurso não está disponível para associação.
flash-claim-invalid-value = Esse valor não tem o formato esperado.
flash-claim-issuer-unreachable = Não foi possível contactar o serviço de início de sessão desse recurso. Tente novamente mais tarde.
flash-claim-linked = Conta associada. Os clientes aplicam a alteração da próxima vez que lhe pedirem autorização.
flash-claim-mismatch = A conta com que iniciou sessão não corresponde ao valor introduzido.
flash-claim-failed = Não foi possível associar a sua conta. Tente novamente.
flash-claim-start-again = O pedido de associação expirou ou não pertence a esta sessão. Comece novamente.
flash-claim-removed = Associação removida. Os clientes aplicam a alteração da próxima vez que lhe pedirem autorização.
flash-claim-nothing-to-remove = Não havia nenhum valor associado para remover.
flash-claim-remove-failed = Não foi possível remover a associação. Tente novamente.
flash-claim-rate-limited = Demasiadas tentativas de associação. Tente novamente mais tarde.
