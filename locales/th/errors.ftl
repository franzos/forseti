# หน้าข้อผิดพลาด
error-reference-id = รหัสอ้างอิง:
error-cta-back-to-sign-in = กลับไปยังหน้าเข้าสู่ระบบ

# การยืนยันการออกจากระบบ OAuth
logout-card-title = ออกจากระบบ { $brand } ด้วยหรือไม่
logout-card-title-direct = ออกจากระบบ { $brand } ใช่หรือไม่
logout-card-subtitle = การดำเนินการนี้จะสิ้นสุดเซสชันของคุณกับ { $brand } และแจ้งให้ทุกแอปที่คุณเข้าสู่ระบบด้วยบัญชีนี้ออกจากระบบ
logout-body-text = หากคุณยังคงเข้าสู่ระบบ บัญชี { $brand } และแอปอื่น ๆ ของคุณจะยังคงเข้าสู่ระบบอยู่ และคุณจะกลับไปที่แอป
logout-body-text-direct = บางแอปอาจเก็บข้อมูลในเครื่องไว้ในแคชชั่วระยะหนึ่ง การออกจากระบบที่นี่จะสิ้นสุดเซสชันที่ { $brand }
logout-action-sign-out = ออกจากระบบทุกที่
logout-action-cancel = ยังคงเข้าสู่ระบบ

# ชื่อและเนื้อหาของกล่องโต้ตอบผู้ดูแลระบบที่ใช้โดย render_admin_error ณ จุดเรียกที่มีภาษาท้องถิ่น
# จุดเรียกที่ไม่มีภาษาท้องถิ่น (ฟังก์ชันช่วย ขอบเขตข้อผิดพลาด) จะคงข้อความภาษาอังกฤษไว้
dialog-identity-unavailable-title = ตัวตนไม่พร้อมใช้งาน
dialog-identity-unavailable-body = เราไม่สามารถโหลดตัวตนนั้นได้ อาจถูกลบไปแล้ว
dialog-recovery-code-failed-title = รหัสกู้คืนล้มเหลว
dialog-recovery-code-failed-body = เราสร้างรหัสกู้คืนแล้วแต่ไม่สามารถเตรียมให้แสดงแบบครั้งเดียวได้ สร้างรหัสใหม่เพื่อลองอีกครั้ง
dialog-disable-failed-title = ปิดใช้งานล้มเหลว
dialog-enable-failed-title = เปิดใช้งานล้มเหลว
dialog-delete-failed-title = ลบล้มเหลว
dialog-revoke-failed-title = เพิกถอนล้มเหลว

# ขอบเขตข้อผิดพลาด (error_boundary.html) กำหนดชื่อ/เนื้อหา/ปุ่มในตัวจัดการ Rust
error-boundary-auth-unavailable-title = การยืนยันตัวตนไม่พร้อมใช้งาน
error-boundary-auth-unavailable-body = เราไม่สามารถเข้าถึงบริการยืนยันตัวตนได้ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-cta-try-again = ลองอีกครั้ง
error-boundary-cta-sign-in = เข้าสู่ระบบ
error-boundary-cta-back-to-settings = กลับไปยังการตั้งค่า
error-boundary-cta-back-to-dashboard = กลับไปยังแดชบอร์ด
error-boundary-cta-back-to-account = กลับไปยังบัญชี
error-boundary-signin-title = การเข้าสู่ระบบไม่พร้อมใช้งาน
error-boundary-signup-title = การลงทะเบียนไม่พร้อมใช้งาน
error-boundary-recovery-title = การกู้คืนไม่พร้อมใช้งาน
error-boundary-verification-title = การยืนยันไม่พร้อมใช้งาน
error-boundary-settings-title = การตั้งค่าไม่พร้อมใช้งาน
error-boundary-logout-title = การออกจากระบบไม่พร้อมใช้งาน
error-boundary-logout-body = เราไม่สามารถดำเนินการออกจากระบบให้เสร็จได้เพราะเข้าถึงบริการยืนยันตัวตนไม่ได้ เซสชันของคุณยังคงใช้งานอยู่ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-sessions-title = เซสชันไม่พร้อมใช้งาน
error-boundary-sessions-body = เราไม่สามารถแสดงรายการเซสชันที่ใช้งานอยู่ของคุณได้ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-authorized-apps-title = แอปที่ได้รับอนุญาตไม่พร้อมใช้งาน
error-boundary-authorized-apps-no-session-body = เราไม่สามารถอ่านเซสชันของคุณได้ โปรดเข้าสู่ระบบอีกครั้ง
error-boundary-authorized-apps-service-body = เราไม่สามารถเข้าถึงบริการ OAuth ได้ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-account-deletion-title = การลบบัญชีล้มเหลว
error-boundary-account-delete-bad-session = เซสชันของคุณอยู่ในสถานะที่ไม่คาดคิด โปรดเข้าสู่ระบบอีกครั้งแล้วลองใหม่
error-boundary-account-delete-sole-owner = คุณเป็นเจ้าของเพียงคนเดียวของ { $names } โอนความเป็นเจ้าของให้สมาชิกอื่นก่อนลบบัญชีของคุณ
error-boundary-account-delete-ownership-check-failed = เราไม่สามารถตรวจสอบความเป็นเจ้าขององค์กรของคุณได้ ไม่มีการเปลี่ยนแปลงใด ๆ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-account-delete-consent-unreachable = เราไม่สามารถเข้าถึงบริการให้ความยินยอมเพื่อแจ้งเตือนแอปที่เชื่อมต่อของคุณได้ ไม่มีการเปลี่ยนแปลงใด ๆ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-account-delete-notifications-failed = เราไม่สามารถเตรียมการแจ้งเตือนการลบได้ ไม่มีการเปลี่ยนแปลงใด ๆ โปรดลองอีกครั้ง
error-boundary-account-delete-failed = เราไม่สามารถลบบัญชีของคุณได้ โปรดลองอีกครั้งในอีกสักครู่
error-boundary-account-export-title = ไม่สามารถส่งออกได้
error-boundary-account-export-failed = เราไม่สามารถรวบรวมข้อมูลส่งออกของคุณได้ เนื่องจากแหล่งข้อมูลแห่งหนึ่งไม่ตอบสนอง ไม่มีการเปลี่ยนแปลงใด ๆ โปรดลองอีกครั้งในอีกสักครู่

# ขอบเขตข้อผิดพลาด SAML (แสดงภายใต้ภาษาท้องถิ่นเริ่มต้น การเรียกกลับ ACS ไม่มีภาษาท้องถิ่นของคำขอ)
error-boundary-sso-unavailable-title = การลงชื่อเข้าใช้ครั้งเดียวไม่พร้อมใช้งาน
error-boundary-sso-unavailable-body = การลงชื่อเข้าใช้ครั้งเดียวไม่พร้อมใช้งานสำหรับที่อยู่นี้ ตรวจสอบลิงก์ที่ผู้ดูแลระบบของคุณให้มา หรือเข้าสู่ระบบด้วยวิธีปกติของคุณ
error-boundary-sso-failed-title = การลงชื่อเข้าใช้ครั้งเดียวล้มเหลว
error-boundary-sso-validation-failed-body = ไม่สามารถตรวจสอบความถูกต้องของการลงชื่อเข้าใช้นี้ได้ เริ่มใหม่จากลิงก์ SSO ขององค์กรของคุณ
error-boundary-sso-upstream-failed-body = บริการลงชื่อเข้าใช้ไม่พร้อมใช้งานชั่วคราว โปรดลองอีกครั้ง
error-boundary-sso-no-email-body = ผู้ให้บริการตัวตนไม่ได้ให้ที่อยู่อีเมลมา ขอให้ผู้ดูแลระบบของคุณแมปแอตทริบิวต์อีเมลบนการเชื่อมต่อ SAML
error-boundary-provider-link-title = ไม่ได้เชื่อมต่อผู้ให้บริการ
error-boundary-provider-link-not-confirmed-body = ไม่มีการเชื่อมต่อใด ๆ: การลงชื่อเข้าใช้นี้ไม่ตรงกับบัญชีที่ผู้ให้บริการระบุ หรือไม่ใช่การลงชื่อเข้าใช้ครั้งใหม่ ลงชื่อเข้าใช้ด้วยผู้ให้บริการอีกครั้งเพื่อเริ่มใหม่
error-boundary-provider-link-elsewhere-body = บัญชีผู้ให้บริการนี้เชื่อมต่อกับบัญชีอื่นอยู่แล้ว จึงไม่มีการเชื่อมต่อใด ๆ
error-boundary-provider-link-has-other-body = บัญชีของคุณเชื่อมต่อกับบัญชีอื่นที่ผู้ให้บริการนี้อยู่แล้ว ยกเลิกการเชื่อมต่อในการตั้งค่าก่อน แล้วลงชื่อเข้าใช้ด้วยผู้ให้บริการอีกครั้ง

# หน้าข้อผิดพลาดของบริการตนเองของ Kratos (error.html) กำหนดค่าสำรองใน Rust
error-page-generic-title = เกิดข้อผิดพลาดบางอย่าง
error-page-generic-body = เราไม่สามารถโหลดหน้าที่ร้องขอได้ ลิงก์อาจหมดอายุหรือถูกใช้ไปแล้ว
error-page-link-expired-title = ลิงก์หมดอายุ
error-page-link-expired-body = ลิงก์นี้ใช้ไม่ได้อีกต่อไป โปรดเริ่มใหม่จากหน้าเข้าสู่ระบบ
error-page-security-title = การตรวจสอบความปลอดภัยล้มเหลว
error-page-already-signed-in-title = เข้าสู่ระบบอยู่แล้ว
error-page-default-message = เราไม่สามารถดำเนินการตามคำขอนั้นได้
error-page-oauth-title = คำขอเข้าสู่ระบบไม่สำเร็จ
error-page-request-expired-body = คำขอเข้าสู่ระบบนี้หมดอายุแล้ว กลับไปที่แอปแล้วเริ่มใหม่อีกครั้ง

# หน้าปฏิเสธการเข้าถึงของด่านผู้ดูแลระบบ (admin/forbidden.html) กำหนดใน Rust
error-admin-access-denied-title = ปฏิเสธการเข้าถึง
error-admin-access-denied-body = บัญชีของคุณไม่ได้รับอนุญาตให้ใช้เครื่องมือผู้ดูแลระบบ
error-admin-access-denied-forseti-body = บัญชีของคุณไม่ได้รับอนุญาตให้ใช้เครื่องมือผู้ดูแลระบบระดับ Forseti ทั้งหมด
error-admin-access-denied-org-body = คุณไม่มีสิทธิ์การเข้าถึงระดับผู้ดูแลระบบขององค์กรนั้น

# SAML ถูกบล็อก
error-saml-blocked-page-title = การลงชื่อเข้าใช้ถูกบล็อก
error-saml-blocked-card-title = เราไม่สามารถลงชื่อเข้าใช้ให้คุณได้
error-saml-unverified-prefix = บัญชีสำหรับ
error-saml-unverified-suffix = มีอยู่แล้วแต่ที่อยู่อีเมลยังไม่ได้รับการยืนยัน ดังนั้นการลงชื่อเข้าใช้ครั้งเดียวจึงไม่สามารถผูกกับบัญชีนั้นได้อย่างปลอดภัย ยืนยันที่อยู่จากอีเมลลงทะเบียนเดิมของคุณ หรือขอความช่วยเหลือจากผู้ดูแลระบบของคุณ
error-saml-cross-org-not-member = บัญชีของคุณยังไม่ได้เป็นสมาชิกขององค์กรนี้ ขอให้ผู้ดูแลระบบของคุณเพิ่มคุณเข้าไป แล้วลองอีกครั้ง
error-saml-conflict = เราไม่สามารถลงชื่อเข้าใช้ให้คุณได้ โปรดติดต่อผู้ดูแลระบบของคุณ
error-saml-blocked-cta = ไปยังหน้าเข้าสู่ระบบ
error-saml-admin-allowlisted = ที่อยู่นี้เป็นบัญชีผู้ดูแลระบบและไม่สามารถลงชื่อเข้าใช้ผ่านผู้ให้บริการยืนยันตัวตนขององค์กรคุณได้ โปรดลงชื่อเข้าใช้โดยตรง
error-saml-unproven-domain = องค์กรของคุณยังไม่ได้ยืนยันโดเมนอีเมลนี้ โปรดขอให้ผู้ดูแลยืนยัน แล้วลองอีกครั้ง
error-saml-confirm-failed = หากต้องการเชื่อมบัญชีนี้กับผู้ให้บริการยืนยันตัวตนขององค์กรคุณ โปรดลงชื่อเข้าใช้ด้วยบัญชีที่เป็นเจ้าของที่อยู่นี้

signed-out-title = คุณออกจากระบบแล้ว
signed-out-subtitle = เซสชันของคุณกับ { $brand } สิ้นสุดแล้ว
signed-out-body = คุณสามารถปิดหน้าต่างนี้ หรือเข้าสู่ระบบอีกครั้งได้ทุกเมื่อ
signed-out-action-sign-in = เข้าสู่ระบบ
