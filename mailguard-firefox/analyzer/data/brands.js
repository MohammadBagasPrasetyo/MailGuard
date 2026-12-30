/**
 * Brand reference database used for impersonation / lookalike detection.
 *
 *  id            stable identifier
 *  name          display name
 *  aliases       names that are distinctive enough to match on their own
 *  weakAliases   short / ambiguous names that only count when the display name
 *                also contains an organisational word (support, team, security...)
 *  tokens        lower-case domain tokens used for typosquat / lookalike checks
 *  domains       registrable domains the brand really uses
 *  domainSuffixes  host suffixes that are official as a whole (e.g. ".go.id")
 *  ccTld         true if <label>.<country-tld> variants are official
 *
 * The list is deliberately conservative: only domains that are well-known to
 * belong to the organisation are listed. Users can extend protection with
 * "Protected domains" and "Trusted domains" in Settings.
 */

const b = (id, name, aliases, tokens, domains, extra = {}) => ({
  id, name, aliases, tokens, domains, weakAliases: [], domainSuffixes: [], ccTld: false, ...extra,
});

export const BRANDS = [
  // ---- Global tech / platforms
  b('paypal', 'PayPal', ['paypal', 'pay pal'], ['paypal'], ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-communication.com'], { ccTld: true }),
  b('google', 'Google', ['google', 'gmail', 'google workspace', 'google drive', 'google docs', 'youtube'], ['google', 'gmail'],
    ['google.com', 'gmail.com', 'googlemail.com', 'youtube.com', 'goo.gl', 'withgoogle.com', 'googleusercontent.com', 'gstatic.com', 'google.org', 'youtu.be', 'googlegroups.com'], { ccTld: true }),
  b('microsoft', 'Microsoft', ['microsoft', 'office 365', 'microsoft 365', 'onedrive', 'sharepoint', 'microsoft teams', 'azure', 'xbox'], ['microsoft', 'office365', 'microsoftonline', 'onedrive', 'sharepoint', 'outlook'],
    ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'windows.com', 'msn.com', 'sharepoint.com', 'onedrive.com', 'skype.com', 'xbox.com', 'azure.com', 'windowsazure.com', 'bing.com', 'hotmail.com', 'microsoft365.com', 'msftconnecttest.com', 'office.net', 'microsoftazuread-sso.com', 'azure.net'],
    { weakAliases: ['outlook', 'teams'] }),
  b('apple', 'Apple', ['apple', 'apple id', 'icloud', 'itunes', 'app store'], ['apple', 'icloud', 'appleid', 'itunes'], ['apple.com', 'icloud.com', 'me.com', 'mac.com', 'itunes.com', 'cdn-apple.com', 'apple.news']),
  b('amazon', 'Amazon', ['amazon', 'amazon prime', 'aws', 'amazon web services', 'prime video', 'audible'], ['amazon', 'amazonprime'],
    ['amazon.com', 'amzn.to', 'amzn.com', 'a.co', 'primevideo.com', 'audible.com', 'amazon.jobs', 'amazonpay.in', 'amazon.dev'], { ccTld: true }),
  b('netflix', 'Netflix', ['netflix'], ['netflix'], ['netflix.com', 'nflxso.net', 'nflxext.com', 'nflximg.net']),
  b('meta', 'Meta / Facebook / Instagram / WhatsApp', ['facebook', 'instagram', 'whatsapp', 'meta platforms', 'messenger'], ['facebook', 'instagram', 'whatsapp', 'facebookmail'],
    ['facebook.com', 'facebookmail.com', 'fb.com', 'fb.me', 'meta.com', 'messenger.com', 'instagram.com', 'whatsapp.com', 'whatsapp.net', 'threads.net', 'oculus.com', 'workplace.com'], { weakAliases: ['meta'] }),
  b('linkedin', 'LinkedIn', ['linkedin'], ['linkedin'], ['linkedin.com', 'licdn.com', 'lnkd.in']),
  b('x', 'X / Twitter', ['twitter'], ['twitter'], ['twitter.com', 'x.com', 't.co', 'twimg.com']),
  b('dropbox', 'Dropbox', ['dropbox'], ['dropbox'], ['dropbox.com', 'dropboxmail.com', 'dropboxusercontent.com', 'db.tt', 'getdropbox.com']),
  b('docusign', 'DocuSign', ['docusign'], ['docusign'], ['docusign.com', 'docusign.net']),
  b('adobe', 'Adobe', ['adobe', 'adobe sign', 'acrobat', 'creative cloud'], ['adobe', 'acrobat'], ['adobe.com', 'adobesign.com', 'adobe.io', 'acrobat.com', 'adobelogin.com', 'creativecloud.com', 'adobe.net']),
  b('zoom', 'Zoom', ['zoom video', 'zoom meeting'], ['zoom'], ['zoom.us', 'zoom.com', 'zoomgov.com'], { weakAliases: ['zoom'] }),
  b('slack', 'Slack', [], ['slack'], ['slack.com', 'slack-edge.com', 'slack-msgs.com', 'slackb.com'], { weakAliases: ['slack'] }),
  b('github', 'GitHub', ['github'], ['github'], ['github.com', 'githubusercontent.com', 'githubassets.com', 'github.blog', 'githubapp.com']),
  b('spotify', 'Spotify', ['spotify'], ['spotify'], ['spotify.com', 'scdn.co']),
  b('yahoo', 'Yahoo', ['yahoo', 'ymail'], ['yahoo'], ['yahoo.com', 'yahooinc.com', 'ymail.com', 'rocketmail.com', 'aol.com'], { ccTld: true }),
  b('discord', 'Discord', ['discord'], ['discord'], ['discord.com', 'discordapp.com', 'discord.gg']),
  b('telegram', 'Telegram', ['telegram'], ['telegram'], ['telegram.org', 't.me', 'telegram.me']),
  b('steam', 'Steam / Valve', ['steam support', 'steam community'], ['steampowered', 'steamcommunity'], ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'], { weakAliases: ['steam'] }),
  b('salesforce', 'Salesforce', ['salesforce'], ['salesforce'], ['salesforce.com', 'force.com', 'exacttarget.com', 'salesforce-sites.com']),
  b('okta', 'Okta', ['okta'], ['okta'], ['okta.com', 'oktapreview.com', 'okta-emea.com']),
  b('godaddy', 'GoDaddy', ['godaddy'], ['godaddy'], ['godaddy.com', 'secureserver.net', 'godaddysites.com']),
  b('cloudflare', 'Cloudflare', ['cloudflare'], ['cloudflare'], ['cloudflare.com', 'cloudflare.net', 'cloudflarestatus.com']),
  b('ebay', 'eBay', ['ebay'], ['ebay'], ['ebay.com', 'ebaystatic.com', 'ebay.us'], { ccTld: true }),
  b('airbnb', 'Airbnb', ['airbnb'], ['airbnb'], ['airbnb.com', 'airbnbmail.com'], { ccTld: true }),
  b('booking', 'Booking.com', ['booking.com'], ['booking'], ['booking.com', 'booking.net']),
  b('uber', 'Uber', ['uber'], ['uber'], ['uber.com', 'ubereats.com']),
  b('walmart', 'Walmart', ['walmart'], ['walmart'], ['walmart.com', 'walmartmobile.com']),
  b('intuit', 'Intuit / QuickBooks', ['intuit', 'quickbooks', 'turbotax'], ['intuit', 'quickbooks', 'turbotax'], ['intuit.com', 'quickbooks.com', 'turbotax.com']),

  // ---- Logistics
  b('dhl', 'DHL', ['dhl'], ['dhl'], ['dhl.com', 'dhl.de', 'dpdhl.com', 'deutschepost.de'], { ccTld: true }),
  b('fedex', 'FedEx', ['fedex'], ['fedex'], ['fedex.com'], { ccTld: true }),
  b('ups', 'UPS', ['united parcel service'], ['ups'], ['ups.com'], { weakAliases: ['ups'], ccTld: true }),
  b('usps', 'USPS', ['usps', 'us postal service', 'united states postal service'], ['usps'], ['usps.com', 'usps.gov']),
  b('posindonesia', 'Pos Indonesia', ['pos indonesia'], ['posindonesia'], ['posindonesia.co.id']),
  b('jne', 'JNE', ['jne express', 'jne'], ['jne'], ['jne.co.id']),
  b('jnt', 'J&T Express', ['j t express', 'jnt express'], ['jtexpress', 'jet'], ['jet.co.id', 'jtexpress.co.id', 'jtexpress.com']),
  b('sicepat', 'SiCepat', ['sicepat'], ['sicepat'], ['sicepat.com']),

  // ---- Global finance
  b('chase', 'Chase / JPMorgan', ['chase bank', 'jpmorgan', 'jp morgan', 'jpmorgan chase'], ['jpmorganchase', 'jpmorgan', 'chase'], ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'], { weakAliases: ['chase'] }),
  b('bofa', 'Bank of America', ['bank of america', 'bofa'], ['bankofamerica', 'bofa'], ['bankofamerica.com', 'bofa.com', 'ml.com', 'merrilledge.com']),
  b('wellsfargo', 'Wells Fargo', ['wells fargo', 'wellsfargo'], ['wellsfargo'], ['wellsfargo.com', 'wf.com']),
  b('citi', 'Citi', ['citibank', 'citigroup'], ['citibank', 'citigroup'], ['citi.com', 'citibank.com', 'citigroup.com'], { weakAliases: ['citi'] }),
  b('hsbc', 'HSBC', ['hsbc'], ['hsbc'], ['hsbc.com'], { ccTld: true }),
  b('sc', 'Standard Chartered', ['standard chartered'], ['standardchartered'], ['sc.com', 'standardchartered.com']),
  b('capitalone', 'Capital One', ['capital one'], ['capitalone'], ['capitalone.com', 'capitalone.co.uk']),
  b('amex', 'American Express', ['american express', 'amex'], ['americanexpress', 'amex'], ['americanexpress.com', 'aexp.com', 'amex.com']),
  b('visa', 'Visa', [], ['visa'], ['visa.com'], { weakAliases: ['visa'], ccTld: true }),
  b('mastercard', 'Mastercard', ['mastercard'], ['mastercard'], ['mastercard.com']),
  b('coinbase', 'Coinbase', ['coinbase'], ['coinbase'], ['coinbase.com']),
  b('binance', 'Binance', ['binance'], ['binance'], ['binance.com', 'binance.us', 'binance.org']),
  b('westernunion', 'Western Union', ['western union'], ['westernunion'], ['westernunion.com']),
  b('wise', 'Wise', ['transferwise'], ['wise', 'transferwise'], ['wise.com', 'transferwise.com'], { weakAliases: ['wise'] }),
  b('stripe', 'Stripe', ['stripe'], ['stripe'], ['stripe.com']),

  // ---- Indonesia: banks, payments, commerce, telco, government
  b('bca', 'BCA', ['bca', 'klikbca', 'bank central asia'], ['bca', 'klikbca'], ['bca.co.id', 'klikbca.com', 'bcadigital.co.id', 'blu.bca.co.id']),
  b('bri', 'Bank BRI', ['bank bri', 'bank rakyat indonesia', 'brimo'], ['bri', 'brimo'], ['bri.co.id', 'bankbri.co.id'], { weakAliases: ['bri'] }),
  b('bni', 'Bank BNI', ['bank bni', 'bank negara indonesia'], ['bni'], ['bni.co.id'], { weakAliases: ['bni'] }),
  b('mandiri', 'Bank Mandiri', ['bank mandiri', 'mandiri', 'livin by mandiri'], ['bankmandiri', 'mandiri'], ['bankmandiri.co.id']),
  b('cimb', 'CIMB Niaga', ['cimb niaga', 'cimb'], ['cimbniaga', 'cimb'], ['cimbniaga.co.id', 'cimbniaga.com']),
  b('permata', 'Permata Bank', ['permata bank', 'permatabank'], ['permatabank', 'permata'], ['permatabank.com', 'permatabank.co.id']),
  b('btn', 'Bank BTN', ['bank btn'], ['btn'], ['btn.co.id'], { weakAliases: ['btn'] }),
  b('danamon', 'Bank Danamon', ['danamon'], ['danamon'], ['danamon.co.id']),
  b('ocbc', 'OCBC', ['ocbc'], ['ocbc'], ['ocbc.id', 'ocbc.com', 'ocbc.com.sg']),
  b('jenius', 'Jenius / BTPN', ['jenius', 'btpn'], ['jenius', 'btpn'], ['jenius.com', 'btpn.com']),
  b('dana', 'DANA', ['dana indonesia', 'dana id'], ['dana'], ['dana.id'], { weakAliases: ['dana'] }),
  b('ovo', 'OVO', [], ['ovo'], ['ovo.id'], { weakAliases: ['ovo'] }),
  b('gojek', 'Gojek / GoPay', ['gojek', 'gopay'], ['gojek', 'gopay'], ['gojek.com', 'gopay.co.id', 'gopay.com', 'gotocompany.com']),
  b('grab', 'Grab', [], ['grab'], ['grab.com'], { weakAliases: ['grab'] }),
  b('shopee', 'Shopee', ['shopee', 'shopeepay'], ['shopee', 'shopeepay'], ['shopee.com', 'shopeepay.co.id'], { ccTld: true }),
  b('tokopedia', 'Tokopedia', ['tokopedia'], ['tokopedia'], ['tokopedia.com', 'tokopedia.link']),
  b('bukalapak', 'Bukalapak', ['bukalapak'], ['bukalapak'], ['bukalapak.com']),
  b('lazada', 'Lazada', ['lazada'], ['lazada'], ['lazada.com'], { ccTld: true }),
  b('traveloka', 'Traveloka', ['traveloka'], ['traveloka'], ['traveloka.com']),
  b('telkomsel', 'Telkomsel', ['telkomsel', 'mytelkomsel'], ['telkomsel'], ['telkomsel.com']),
  b('indosat', 'Indosat', ['indosat', 'indosat ooredoo'], ['indosat', 'indosatooredoo'], ['indosatooredoo.com', 'indosat.com', 'ioh.co.id']),
  b('xl', 'XL Axiata', ['xl axiata'], ['xlaxiata'], ['xl.co.id', 'xlaxiata.co.id'], { weakAliases: ['xl'] }),
  b('pln', 'PLN', ['pln mobile', 'perusahaan listrik negara'], ['pln'], ['pln.co.id'], { weakAliases: ['pln'] }),
  b('gov-id', 'Indonesian government (.go.id)',
    ['direktorat jenderal pajak', 'djp online', 'bea cukai', 'bpjs ketenagakerjaan', 'bpjs kesehatan', 'kominfo', 'komdigi', 'kepolisian', 'polri', 'ojk', 'bank indonesia'],
    ['pajak', 'beacukai', 'bpjs', 'kominfo', 'komdigi', 'polri'], ['bi.go.id'], { domainSuffixes: ['.go.id'], weakAliases: ['djp', 'bpjs'] }),
];

export const BRAND_BY_ID = new Map(BRANDS.map((x) => [x.id, x]));
