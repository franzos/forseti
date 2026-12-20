# 原生身份后端发送的邮件 (templates/mail)

mail-verification-code-subject = 使用代码 { $code } 验证你的账号
mail-verification-code-intro = 输入此代码以验证你的 { $site } 账号：
mail-verification-code-link = 或打开此链接：
mail-recovery-code-subject = 使用代码 { $code } 恢复对你账号的访问
mail-recovery-code-intro = 输入此代码以恢复对你的 { $site } 账号的访问：
mail-login-code-subject = 使用代码 { $code } 登录你的账号
mail-login-code-intro = 输入此代码以登录你的 { $site } 账号：

mail-password-changed-subject = 你的密码已更改
mail-password-changed-body = 你的 { $site } 账号密码已于 { $at } UTC 更改。
mail-second-factor-added-subject = 你的账号已添加第二重身份验证
mail-second-factor-added-body = 你的 { $site } 账号已于 { $at } UTC 添加第二重身份验证。
mail-second-factor-removed-subject = 你的账号已移除第二重身份验证
mail-second-factor-removed-body = 你的 { $site } 账号已于 { $at } UTC 移除第二重身份验证。
mail-passkey-added-subject = 你的账号已添加通行密钥
mail-passkey-added-body = 你的 { $site } 账号已于 { $at } UTC 添加通行密钥。
mail-passkey-removed-subject = 你的账号已移除通行密钥
mail-passkey-removed-body = 你的 { $site } 账号已于 { $at } UTC 移除通行密钥。
mail-recovery-completed-subject = 你的账号已恢复
mail-recovery-completed-body = 你的 { $site } 账号已于 { $at } UTC 通过恢复代码恢复。
mail-address-changed-subject = 你的邮箱地址已更改
mail-address-changed-body = 你的 { $site } 账号的邮箱地址已于 { $at } UTC 从此地址更改为其他地址。
mail-provider-linked-subject = 你的账号已关联一个登录方式
mail-provider-linked-body = 你的 { $site } 账号已于 { $at } UTC 关联一个登录方式。
mail-provider-unlinked-subject = 你的账号已解除关联一个登录方式
mail-provider-unlinked-body = 你的 { $site } 账号已于 { $at } UTC 解除关联一个登录方式。
mail-password-disabled-subject = 你的密码已被停用
mail-password-disabled-body = 由于登录失败次数过多，你的 { $site } 账号密码已于 { $at } UTC 被停用。如需再次使用，请恢复你的账号。

mail-notice-closing-recover = 如果这不是你本人操作，请在此恢复你的账号：{ $url }
mail-notice-closing-recover-support = 如果这不是你本人操作，请在此恢复你的账号：{ $url }，或联系 { $support }。
mail-notice-closing-support = 如果这不是你本人操作，请联系 { $support }。
mail-notice-closing-admin = 如果这不是你本人操作，请联系 { $site } 的管理员。
