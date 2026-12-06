// İstifadə şərtləri və fəaliyyət jurnalı bildirişi. Versiya backend-dəki config.TERMS_VERSION ilə
// eyni olmalıdır: mətn dəyişəndə hər ikisini dəyişin, onda hamıdan növbəti girişdə yenidən soruşulur.
export const TERMS_VERSION = '2026-12-06'

export const TERMS_SUMMARY =
  'Giriş, scan, export və admin əməliyyatlarınız təhlükəsizlik jurnalına yazılır (vaxt, IP ünvanı, nə edildi). ' +
  'Şifrə heç vaxt yazılmır. Jurnala yalnız admin, yalnız zəruri hallarda və səbəb göstərərək baxır; qeydlər 90 gündən sonra silinir.'

export interface TermsSection {
  title: string
  items: string[]
}

export const TERMS: TermsSection[] = [
  {
    title: '1. Omicron nə üçündür',
    items: [
      'Omicron şirkətin xaricdən görünən hücum səthini yalnız açıq (passiv) mənbələrdən toplayır. Şirkətin serverlərinə heç bir paket göndərilmir.',
      'Yalnız sizin və ya təşkilatınızın sahib olduğu, yaxud yoxlamaq üçün yazılı icazə aldığınız domenləri scan edin. Analitiklər real domenləri yalnız admin təsdiqlədiyi siyahıdan (SCOPE_ALLOWLIST) scan edə bilər.',
      'Lookalike domenin mövcud olması fişinq sübutu deyil: hər tapıntını insan yoxlamalıdır.',
    ],
  },
  {
    title: '2. Hesab',
    items: [
      'Qeydiyyatdan sonra hesab "Baxış" rolu ilə yaranır və admin təsdiqləyənə qədər daxil olmaq olmur. Rolu admin seçir.',
      'Hesabınızı və şifrənizi başqası ilə paylaşmayın. Hər hərəkət hesabın sahibinin adına yazılır.',
      'Scan nəticələri komandanın ortaq iş sahəsidir: təsdiqlənmiş bütün istifadəçilər görə bilər. Soldakı "Mənim scan-larım" yalnız sizin başlatdıqlarınızı göstərir.',
    ],
  },
  {
    title: '3. Fəaliyyət jurnalına nə yazılır',
    items: [
      'Giriş və çıxış vaxtı, IP ünvanı; uğursuz girişlərdə yalnız IP ünvanı (yazılan ad saxlanmır, çünki adamlar bəzən ad yerinə şifrəni yazır).',
      'Scan başlatma (rədd edilən cəhdlər də), export, sübut paketi, AI planı.',
      'Admin əməliyyatları: hesab təsdiqi, rol dəyişməsi, silmə, scan silmə, admin panelin açılması, icazəsiz giriş cəhdləri.',
      'Şifrələr, API açarları və scan nəticələrinin özü jurnala yazılmır.',
    ],
  },
  {
    title: '4. Niyə yazılır',
    items: [
      'Hesabınızın təhlükəsizliyi: oğurlanmış hesabı, tanımadığınız ünvandan girişi və çox sayda uğursuz cəhdi görmək üçün.',
      'Sui-istifadənin qarşısını almaq: icazəsiz domenlərin scan edilməsini aşkar etmək üçün.',
      'Hesabatlılıq: kimin hansı dəyişikliyi etdiyini sonradan sübut etmək üçün (kibertəhlükəsizlik alətində bu tələbdir).',
      'Jurnal performans qiymətləndirməsi, iş vaxtına nəzarət və ya reklam üçün istifadə edilmir.',
    ],
  },
  {
    title: '5. Kim və nə vaxt baxa bilər',
    items: [
      'Yalnız admin rolu olan şəxs, şifrəsini yenidən yazaraq admin panelini açdıqdan sonra.',
      'Yalnız zəruri hallarda: təhlükəsizlik hadisəsi, sui-istifadə şübhəsi, sizin öz müraciətiniz, qanuni tələb və ya planlı təhlükəsizlik yoxlaması. Admin jurnalı açanda səbəbi seçməlidir.',
      'Adminin jurnala hər baxışı və səbəbi də jurnala yazılır, yəni nəzarət edənə də nəzarət var.',
    ],
  },
  {
    title: '6. Saxlama və hüquqlarınız',
    items: [
      'Qeydlər 90 gün saxlanır, sonra avtomatik silinir.',
      'Öz qeydlərinizi istənilən vaxt Ayarlar → "Mənim fəaliyyətim" bölməsində görə bilərsiniz.',
      'Hesabınız silinsə də, qeydlər təhlükəsizlik səbəbi ilə saxlama müddəti bitənə qədər qalır.',
      'Suallar və ya düzəliş istəyi üçün komandanın admininə yazın.',
    ],
  },
]
