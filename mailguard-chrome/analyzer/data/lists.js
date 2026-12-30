/**
 * Static reference lists used by the analyzers. All lists are plain data so
 * they can be audited and extended without touching detection logic.
 */

export const FREEMAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.id', 'yahoo.co.uk', 'yahoo.co.jp', 'ymail.com',
  'rocketmail.com', 'outlook.com', 'hotmail.com', 'hotmail.co.uk', 'live.com', 'msn.com', 'aol.com',
  'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'mail.com', 'gmx.com',
  'gmx.net', 'gmx.de', 'zoho.com', 'yandex.com', 'yandex.ru', 'mail.ru', 'qq.com', '163.com', '126.com',
  'sina.com', 'tutanota.com', 'tuta.io', 'inbox.com', 'fastmail.com', 'rediffmail.com', 'web.de',
  'libero.it', 'naver.com', 'daum.net', 'hanmail.net',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly',
  'rebrand.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 's.id', 'bit.do', 'lnkd.in', 'soo.gd', 't.ly', 'v.gd',
  'clck.ru', 'shorte.st', 'adf.ly', 'bc.vc', 'tr.im', 'qr.net', '1url.com', 'kutt.it', 'u.to', 'zpr.io',
  'ift.tt', 'x.co', 'tny.im', 'shorturl.asia', 'short.io', 'tiny.one', 'urlz.fr', 'lc.cx', 'gg.gg',
  'rotf.lol', 'is.gd', 'cutt.us', 'chilp.it', 'qrco.de', 'l.ead.me', 'smarturl.it', 'trib.al',
]);

export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'link', 'work', 'support', 'rest',
  'country', 'kim', 'loan', 'men', 'review', 'stream', 'download', 'racing', 'win', 'bid', 'trade',
  'accountant', 'science', 'party', 'date', 'faith', 'cricket', 'gdn', 'icu', 'buzz', 'cyou', 'cfd',
  'sbs', 'monster', 'quest', 'cam', 'bond', 'hair', 'beauty', 'skin', 'mom', 'lol', 'ru.com', 'pw',
  'su', 'vip', 'wang', 'zone', 'live', 'rocks', 'fit', 'surf',
]);

/** Bulk-mail / transactional providers: mismatched Return-Path or tracking links are normal here. */
export const ESP_DOMAINS = new Set([
  'sendgrid.net', 'sendgrid.com', 'amazonses.com', 'mailchimp.com', 'mcsv.net', 'rsgsv.net',
  'list-manage.com', 'mandrillapp.com', 'mailgun.org', 'mailgun.net', 'sparkpostmail.com',
  'sparkpost.com', 'postmarkapp.com', 'pstmrk.it', 'constantcontact.com', 'ctctcdn.com',
  'hubspotemail.net', 'hubspot.com', 'hs-send.com', 'salesforce.com', 'exacttarget.com',
  'marketingcloud.com', 'mktomail.com', 'marketo.com', 'klaviyomail.com', 'klaviyo.com',
  'sendinblue.com', 'brevo.com', 'mailjet.com', 'mjt.lu', 'campaign-archive.com', 'createsend.com',
  'cmail19.com', 'cmail20.com', 'getresponse.com', 'convertkit.com', 'intercom-mail.com',
  'customeriomail.com', 'iterable.com', 'braze.com', 'sailthru.com', 'e2ma.net', 'emlsnd.com',
  'zendesk.com', 'freshdesk.com', 'mailerlite.com', 'moosend.com', 'beehiiv.com', 'substack.com',
  'sendpulse.com', 'mailtrap.io', 'smtp2go.com', 'sendcloud.net', 'em-sd.com', 'mlsend.com',
]);

/** Query-string parameter names that commonly carry a redirect target. */
export const REDIRECT_PARAMS = new Set([
  'url', 'u', 'redirect', 'redirect_uri', 'redirect_url', 'redirecturl', 'return', 'returnurl',
  'return_url', 'returnto', 'next', 'dest', 'destination', 'goto', 'target', 'link', 'continue',
  'rurl', 'r', 'to', 'out', 'forward', 'q', 'uri', 'service', 'callback', 'back', 'ref_url',
]);

/** Words that, combined with a brand token in a domain, signal a lookalike. */
export const DOMAIN_LURE_WORDS = new Set([
  'secure', 'security', 'login', 'logon', 'signin', 'sign', 'verify', 'verification', 'account',
  'accounts', 'support', 'update', 'service', 'services', 'billing', 'help', 'pay', 'payment',
  'wallet', 'id', 'auth', 'confirm', 'recovery', 'unlock', 'alert', 'notice', 'official', 'online',
  'web', 'mobile', 'customer', 'care', 'portal', 'access', 'helpdesk', 'banking', 'bank', 'safe',
  'center', 'team', 'resolution', 'validate', 'restore', 'suspend', 'limited', 'refund', 'claim',
  'reward', 'bonus', 'promo', 'klaim', 'verifikasi', 'akun', 'resmi', 'layanan',
]);

/** Display-name words that suggest an organisational / authority role. */
export const ROLE_WORDS = [
  'support', 'security', 'service', 'services', 'helpdesk', 'help desk', 'customer care',
  'customer service', 'billing', 'payroll', 'accounts', 'account team', 'admin', 'administrator',
  'it department', 'it support', 'hr', 'human resources', 'noreply', 'no reply', 'notification',
  'alert', 'verification', 'team', 'official', 'compliance', 'fraud', 'refund',
];

export const EXEC_TITLES = [
  'ceo', 'cfo', 'coo', 'cto', 'chief executive', 'chief financial', 'president', 'managing director',
  'director', 'chairman', 'direktur', 'komisaris', 'founder', 'owner', 'vp ', 'vice president',
];
