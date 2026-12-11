let initializeApp;
let getFirestore;
let doc;
let getDoc;
let getDocs;
let setDoc;
let deleteDoc;
let runTransaction;
let onSnapshot;
let authSdk;
let appAuth;
let getDocFromServer;
let storageV2;
let storageSdk;
let storageMeta = null;
let durableState = null;
let verifiedActor = null;
let collection;
let query;
let where;
let getStorage;
let storageRef;
let uploadBytes;
let getDownloadURL;

const status = document.getElementById("status");
const nav = document.getElementById("nav");
const app = document.getElementById("app");
const sessionControls = document.getElementById("sessionControls");
const saveToast = document.getElementById("saveToast");
let saveToastTimer = null;

const showSaveToast = (message, type = "ok", options = {}) => {
  if (!saveToast || !message) return;
  window.clearTimeout(saveToastTimer);
  saveToast.textContent = message;
  saveToast.className = `save-toast show ${type}`;
  saveToast.hidden = false;
  if (!options.hold) {
    saveToastTimer = window.setTimeout(() => {
      saveToast.classList.remove("show");
      window.setTimeout(() => {
        if (!saveToast.classList.contains("show")) saveToast.hidden = true;
      }, 220);
    }, options.duration || 1800);
  }
};

const savingToast = (message = "저장 중입니다...") => showSaveToast(message, "saving", { hold: true });
const saveDoneToast = (message = "저장 완료") => showSaveToast(message, "ok");
const saveErrorToast = (message = "저장 실패") => showSaveToast(message, "error", { duration: 2600 });

const setButtonBusy = (button, busy, message = "저장 중...") => {
  if (!button) return;
  if (busy) {
    if (!button.dataset.originalText) button.dataset.originalText = button.textContent;
    button.textContent = message;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
  } else {
    if (button.dataset.originalText) button.textContent = button.dataset.originalText;
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
};



const primaryMenus = [
  ["use", "케이스 입력"],
  ["receipts", "입고"],
  ["morningcount", "실사·재고"],
  ["history", "사용내역"]
];

const secondaryMenus = [
  ["dashboard", "업무 현황"],
  ["purchase", "구매 신청"],
  ["settings", "관리자 설정"]
];

const menus = [...primaryMenus, ...secondaryMenus];

const roleAllowedViews = {
  admin: ["dashboard", "morningcount", "use", "edit", "history", "purchase", "receipts", "settings"],
  manager: ["dashboard", "morningcount", "use", "edit", "history", "purchase", "receipts", "settings"],
  receiver: ["purchase", "receipts"],
  staff: ["dashboard", "morningcount", "use", "edit", "history", "purchase"]
};

const roleLabels = {
  admin: "관리자",
  manager: "책임사용자",
  receiver: "입고담당자",
  staff: "일반사용자"
};

const settingsMenus = [
  ["prescriptions", "재료·코드 관리"],
  ["products", "재고제품 상세"],
  ["patterns", "원장별 처방"],
  ["doctors", "원장관리"],
  ["surgeries", "수술관리"],
  ["usageRules", "수술별 사용관리"],
  ["implantVendors", "임플란트 업체"],
  ["backup", "백업"],
  ["storage", "처방코드·저장 관리"]
];

const blankState = () => ({
  products: [],
  doctors: [],
  surgeries: [],
  receipts: [],
  usages: [],
  roomRefills: [],
  morningCounts: [],
  usageRules: [],
  prescriptionMaterialSettings: [],
  prescriptionPatternSettings: [],
  purchaseRequests: [],
  ocsCatalog: [],
  hiddenLowProductIds: [],
  backupVersions: [],
  updatedAt: ""
});

const seedDoctors = [
  "NS3",
  "NS2",
  "NS19",
  "NS8",
  "NS9",
  "NS25",
  "NS26",
  "NS34",
  "NS38",
  "NS11",
  "NS42",
  "NS52",
  "CS13",
  "GS8",
  "OS1",
  "OS3",
  "OS8",
  "OS10",
  "OS14",
  "OS22",
  "OS24",
  "OS25",
  "NS39",
  "NS51",
  "URO1",
  "NS23",
  "OS26",
  "URO2"
];
const defaultDepartmentOnlyNames = ["NS", "OS", "CS", "GS", "URO"];

const seedSurgeries = [
  { department: "OS", name: "A/S 수술" },
  { department: "OS", name: "A/S Shoulder" },
  { department: "OS", name: "A/S Knee" },
  { department: "OS", name: "A/S Ankle" },
  { department: "OS", name: "A/S Elbow" },
  { department: "OS", name: "기타수술" },
  { department: "OS", name: "ORIF" },
  { department: "OS", name: "Debri" },
  { department: "OS", name: "Repair" },
  { department: "OS", name: "Recon 등" },
  { department: "OS", name: "A/S & HTO" },
  { department: "OS", name: "TSRA/TARA" },
  { department: "OS", name: "TKRA/UKA" },
  { department: "OS", name: "THRA/BHR" },
  { department: "OS", name: "Removal 수술" },
  { department: "NS", name: "MD/MF/LF 50이상" },
  { department: "NS", name: "MD/MF/LF 49이하" },
  { department: "NS", name: "PEID(MIS) 50이상" },
  { department: "NS", name: "PEID(MIS) 49이하" },
  { department: "NS", name: "PEID(MIS) O-arm" },
  { department: "NS", name: "Fusion 50이상" },
  { department: "NS", name: "Fusion 49이하" },
  { department: "NS", name: "ACDF 50이상" },
  { department: "NS", name: "ACDF 49이하" },
  { department: "NS", name: "TDR 50이상" },
  { department: "NS", name: "TDR 49이하" },
  { department: "NS", name: "Foraminotomy 50이상" },
  { department: "NS", name: "Foraminotomy 49이하" },
  { department: "NS", name: "Laminoplasty 50이상" },
  { department: "NS", name: "Laminoplasty 49이하" },
  { department: "NS", name: "Lateral mass screw" },
  { department: "NS", name: "Corpectomy 50이상" },
  { department: "NS", name: "Corpectomy 49이하" },
  { department: "NS", name: "Hybride 50이상" },
  { department: "NS", name: "Hybride 49이하" },
  { department: "NS", name: "PVA" },
  { department: "NS", name: "TBA" }
];

const seedProductsText = `비급여	floseal			0	120
인체조직	OSG 1cc	올소		15	15
ANCHOR	Healicoil 4.5	남양	ANCHOR	10	10
인체조직	OSG 3cc	올소		25	25
ANCHOR	Healicoil 5.5	남양	ANCHOR	15	15
비급여	M-clot			0	100
인체조직	RAFUGEN 3cc	남양		15	15
ANCHOR	Foot Print 4.5	남양	ANCHOR	5	5
인체조직	Bone chip 15cc	한공조		3	3
ANCHOR	Healmax 4.8	남양	ANCHOR	20	20
비급여	Mediclore			0	80
인체조직	Bone chip 30cc	한공조		3	3
ANCHOR	Peek Lateral 4.5	남양	ANCHOR	30	30
인체조직	Bone chip 15cc	두성		15	15
ANCHOR	Osteoraptor	남양	ANCHOR	10	10
비급여	Tendoregen3cc			0	120
인체조직	Bone chip 30cc	두성		10	10
ANCHOR	Flexible Cannula 6.5*75 (주황)	남양	Cannula	10	10
인체조직	Bone chip 15cc	한솔		3	3
ANCHOR	Flexible Cannula 8.0*75 (연두)	남양	Cannula	10	10
비급여	Histoacyl			0	100
인체조직	Bone chip 30cc	한솔		3	3
ANCHOR	CG Derm 3*4	남양	etc	7	7
인체조직	TriCotical bone 40*20	한솔		2	2
ANCHOR	CG Derm 4*6	남양	etc	2	2
비급여	Klotpad			0	50
인체조직	Bongener 1cc	GSMedical		15	15
ANCHOR	Endo Button	남양	etc	3	3
인체조직	Osteopax	GSMedical		35	35
ANCHOR	Brostrom	남양	small joint	10	10
비급여	Tendoregen 1cc			0	50
인체조직	EXO cement	GSMedical		10	10
ANCHOR	Juggerknot 1.5	남양	small joint	15	15
인체조직	grafton	Medtronic		5	5
ANCHOR	Juggerknot 2.9	남양	small joint	13	13
비급여	Exofin(OS)			0	150
인체조직	BIO Dura (써지시스) 7*20	루모스메디칼		2	2
ANCHOR	Juggerknot 1.4 short	남양	small joint	5	5
인체조직	BIO Dura (써지시스) 7*10	루모스메디칼		2	2
ANCHOR	Juggerknot 1.0 mini	남양	small joint	4	4
비급여	타우로린			0	60
인체조직	Duragen 1*3	서림		4	4
ANCHOR	Swivelock 4.75 close	써지케어	ANCHOR	10	10
인체조직	Duragen 3*3	서림		2	2
ANCHOR	Swivelock 4.75 Tape	써지케어	ANCHOR	5	5
비급여	HydroCool			0	50
인체조직	Novosis 0.5g	CG bio		5	5
ANCHOR	Swivelock 4.75 self punch	써지케어	ANCHOR	2	2
인체조직	Novosis 1.0g	CG bio		5	5
ANCHOR	Push Lock 2.9	써지케어	ANCHOR	10	10
비급여	viscoseal			0	40
인체조직	Lyoplant 6*14	네오메드		2	2
ANCHOR	Fiber Tak 2.6	써지케어	ANCHOR	10	10
인체조직	Neuro-Pach 4*5	네오메드		2	2
ANCHOR	small joint 2.4	써지케어	small joint	6	6
비급여	hyazen 1cc			0	30
인체조직	Neuro-Pach 6*14	네오메드		1	1
ANCHOR	small joint 3.0	써지케어	small joint	8	8
인체조직	Lyoplant Onlay 10*12.5	네오메드		2	2
ANCHOR	Passport cannula 8*3	써지케어	Cannula	10	10
비급여	hyazen 3cc			0	40
인체조직	Lyoplant Onlay 7.5*7.5	네오메드		3	3
ANCHOR	Passport cannula 8*4	써지케어	Cannula	5	5
인체조직	Lyoplant Onlay 5*5	네오메드		2	2
ANCHOR	Passport cannula 10*4	써지케어	Cannula	10	10
비급여	hemostop			0	70
인체조직	Oxiplex	메디쉐어		7	7
ANCHOR	Solid Cannula 5.5 Ring type	와이즈메디칼	Cannula	10	10
인체조직	Novosis Trauma 0.5g	A-Tec		5	5
ANCHOR	Solid Cannula 5.5 non screw	와이즈메디칼	Cannula	15	15
비급여	wound clot			0	20
인체조직	Novosis Trauma 1.0g	A-Tec		5	5
ANCHOR	Solid Cannula 8.5	와이즈메디칼	Cannula	10	10
ANCHOR	Iconix 1.4	와이즈메디칼	ANCHOR	10	10
비급여	interguard			0	50
ANCHOR	Iconix 2.3	와이즈메디칼	ANCHOR	5	5
ANCHOR	Omeganut	골드메디	small joint	8	8
비급여	이노그램			0	30
ANCHOR	Mega suture 4.5(M)	골드메디	ANCHOR	10	10
ANCHOR	Mega suture 5.5(M)	골드메디	ANCHOR	2	2
비급여	Surgi Cure			0	5
ANCHOR	Mega suture 4.75(L)	골드메디	ANCHOR	10	10`;

let state = blankState();
let currentView = "dashboard";
let currentSettingsView = "products";
let commonHandlersBound = false;
let currentReceiptView = "nonpay";
let currentImplantSubView = "today";
let pendingEditUsageId = "";
let db;
let ref;
let storage;
let storageFallback;
let preferredImplantStorageBucket = null;
let unsubscribe;
let implantRecordsUnsubscribe;
let implantVendorsUnsubscribe;
let pendingUsagesUnsubscribe;
let hydrated = false;
// 저장 진행 여부는 카운터로 관리한다. 저장이 겹쳐도(예: 사용내역 저장 직후
// 임플란트 사진 저장) 모든 저장이 끝나기 전에는 onSnapshot 가드가 풀리지 않게 한다.
let savingCount = 0;
let saving = false;
// 마지막 로컬 저장 시각 — 저장 직후 도착하는 과거 스냅샷 에코를 걸러내는 데 쓴다.
let lastLocalSaveAt = 0;
let implantRecords = [];
let implantVendors = [];
let pendingUsages = [];
let suppressPendingUsagesRender = false;
let implantRecordsLoaded = false;
let implantRecordsLoading = false;
let productCategoryToKeepOpen = "";
let useEntryDirty = false;
let editEntryDirty = false;
let productFormDirty = false;
let prescriptionSettingsDirty = false;
let morningCountDirty = false;
let deferredUseEntryRender = false;
const useEntryAutosaveKey = () => 'orInventoryUseEntryDraft:' + appAuth?.currentUser?.uid;
const useEntryAutosaveMaxAgeMs = 12 * 60 * 60 * 1000;

if (!window.ORInventoryUtils) throw new Error("공통 유틸 모듈을 불러오지 못했습니다.");
const {
  uid,
  today,
  num,
  alphaFirstCompare,
  sameId,
  normalizedName,
  departmentCode,
  productCategory,
  productCategoryLabel,
  formatDateTime,
  escapeHtml,
  capitalize
} = window.ORInventoryUtils;
let renderedDate = today();
const byName = (a, b) => alphaFirstCompare(a.name, b.name);
const productSortOrderValue = (item) => {
  const value = Number(item?.sortOrder);
  return Number.isFinite(value) && value > 0 ? value : null;
};
const productDisplaySort = (category = "") => (a, b) => {
  const normalizedCategory = productCategory(category || a?.category || b?.category || "");
  if (normalizedCategory === "비급여") {
    const leftOrder = productSortOrderValue(a);
    const rightOrder = productSortOrderValue(b);
    if (leftOrder !== null && rightOrder !== null && leftOrder !== rightOrder) return leftOrder - rightOrder;
    if (leftOrder !== null && rightOrder === null) return -1;
    if (leftOrder === null && rightOrder !== null) return 1;
  }
  return byName(a, b);
};
const nonpayProductsInDisplayOrder = () => state.products
  .filter((item) => productCategory(item.category) === "비급여")
  .sort(productDisplaySort("비급여"));
const normalizeNonpaySortOrders = () => {
  nonpayProductsInDisplayOrder().forEach((item, index) => {
    item.sortOrder = (index + 1) * 10;
  });
};
const nextNonpaySortOrder = (excludeId = "") => {
  const orders = nonpayProductsInDisplayOrder()
    .filter((item) => !sameId(item.id, excludeId))
    .map(productSortOrderValue)
    .filter((value) => value !== null);
  return orders.length ? Math.max(...orders) + 10 : (nonpayProductsInDisplayOrder().length + 1) * 10;
};
const productById = (id) => state.products.find((item) => item.id === id);
const isVendorManagedProduct = (product) =>
  productCategory(product?.category) === "인체조직" && Boolean(product?.vendorManaged);
const isUnconfirmedStock = (product) => window.ORPurchase.unconfirmed(product);
const isPurchaseProduct = (product) => window.ORPurchase.isPurchase(product);
const stockDisplay = (product) => window.ORPurchase.stockText(product);
const departmentById = (id) => state.doctors.find((item) => item.id === id);
const surgeryById = (id) => state.surgeries.find((item) => item.id === id);
const usageRuleById = (id) => state.usageRules.find((item) => sameId(item.id, id));
const surgeryDoctorIds = (surgery) => Array.isArray(surgery?.doctorIds) ? surgery.doctorIds.filter(Boolean).map(String) : [];
const isCommonSurgery = (surgery) => surgeryDoctorIds(surgery).length === 0;
const surgeryVisibleForDoctor = (surgery, doctorId) => isCommonSurgery(surgery) || surgeryDoctorIds(surgery).some((id) => sameId(id, doctorId));
const visibleSurgeriesFor = (department, doctorId) => state.surgeries
  .filter(item => item.active !== false)
  .sort((a, b) => alphaFirstCompare(a.name, b.name))
  .filter((item) => (item.department || inferSurgeryDepartment(item.name)) === department)
  .filter((item) => doctorId && surgeryVisibleForDoctor(item, doctorId));

const PRESCRIPTION_MATERIAL_GROUPS = ["수술팩", "Suture material", "비급여", "GS", "URO", "약물", "일반재료"];
const normalizedPrescriptionCatalogName = (value) => String(value || "")
  .normalize("NFKC")
  .toLowerCase()
  .replace(/[^a-z0-9가-힣]+/g, "");
const prescriptionBaseSettingId = (name) => `prescription-base:${normalizedPrescriptionCatalogName(name)}`;
// 패턴에는 있으나 표시 마스터에 없는 항목을 조용히 누락하지 않는다.
// 경고 전용이며 자동 처방·재고 연결·수량 변환은 수행하지 않는다.
const prescriptionUnrepresentedItems = (pattern, materials) => {
  const names = new Set((materials || []).flatMap(m => [m.name, ...(m.aliases || [])])
    .filter(Boolean).map(normalizedPrescriptionCatalogName));
  return (pattern?.items || []).filter(item => ![item.name, item.canonicalName].filter(Boolean)
    .some(name => names.has(normalizedPrescriptionCatalogName(name))));
};
const prescriptionCoverageWarningHtml = (pattern, materials) => {
  const missing = prescriptionUnrepresentedItems(pattern, materials);
  if (!missing.length) return '';
  return `<section class="card" id="prescriptionCoverageWarning" role="status"><strong>표시 연결 확인 필요 · ${missing.length}항목</strong><p>아래 항목은 등록된 수술 패턴에 있지만 사용 중인 처방 재료 목록과 연결되지 않아 입력 행에 표시되지 않습니다. 현재 목록을 완성된 약속 처방으로 간주하지 마세요. 관리자에게 비활성화 여부와 명칭·규격 확인을 요청해 주세요.</p><ul>${missing.map(item => `<li>${escapeHtml(item.name || item.canonicalName || '명칭 확인 필요')}</li>`).join('')}</ul><p class="helper">이 안내만으로 처방이 선택되거나 재고가 차감되지 않습니다.</p></section>`;
};
const prescriptionBaseCatalog = () => Array.isArray(window.ORPrescriptionPatterns?.materialCatalog)
  ? window.ORPrescriptionPatterns.materialCatalog
  : [];
const prescriptionSettingRecords = (targetState = state) => Array.isArray(targetState?.prescriptionMaterialSettings)
  ? targetState.prescriptionMaterialSettings
  : [];
const prescriptionProductMatchByName = (name) => {
  const needle = normalizedPrescriptionCatalogName(name);
  if (!needle || needle.length < 3) return null;
  const setting = prescriptionSettingRecords().find(item => [item.name, ...(item.aliases || [])].some(n => normalizedPrescriptionCatalogName(n) === needle));
  if (setting?.inventoryMode === 'excluded') return null;
  if (setting?.linkedProductId) { const p = productById(setting.linkedProductId); return p?.active !== false ? p || null : null; }
  const matches = state.products.filter((product) => {
    const candidate = normalizedPrescriptionCatalogName(product.name);
    return product.active !== false && candidate === needle;
  });
  return matches.length === 1 ? matches[0] : null;
};
const inferredPrescriptionMaterialGroup = (material) => {
  const section = material?.section || "공통재료";
  if (section === "수술팩·행위료") return "수술팩";
  const materialNames = [material?.name, ...(Array.isArray(material?.aliases) ? material.aliases : [])].filter(Boolean);
  const matchedProduct = materialNames.map(prescriptionProductMatchByName).find(Boolean);
  const knownNonpayName = /FLOSEAL|플로실|M-?CLOT|MEDICLORE|TENDOREGEN|HISTOACRYL|KLOTPAD|EXOFIN|타우로린|TAUROL|HYDROCOOL|VISCOSEAL|HYAZEN|HYAGEN|HEMOSTOP|WOUND CLOT|INTERGUARD|이노그램|INOGRAM|SURGI CURE/i.test(materialNames.join(" "));
  if ((matchedProduct && productCategory(matchedProduct.category) === "비급여") || knownNonpayName) return "비급여";
  if (section === "봉합사") return "Suture material";
  if (section === "GS") return "GS";
  if (section === "URO") return "URO";
  if (section === "약물") return "약물";
  return "일반재료";
};
const inferredPrescriptionSizeFamily = (material) => {
  const upper = String(material?.name || "").normalize("NFKC").toUpperCase();
  const hint = String(material?.group || "").normalize("NFKC").toUpperCase();
  if (hint === "일반팩") return "세종 수술팩";
  if (hint === "OS8 HIP PACK") return "YK 수술팩";
  if (hint === "MIS, GS PACK") return "앤티아이 수술팩";
  const familyRules = [
    [/VICRYL PLUS/, "VICRYL PLUS"], [/NOVOSYN/, "NOVOSYN"], [/REXLON BLUE NYLON/, "REXLON BLUE NYLON"],
    [/^NYLON /, "NYLON"], [/BLACK SILK/, "BLACK SILK"], [/SOF-?SILK|SOFSILK/, "SOF SILK"],
    [/MERSILK/, "MERSILK"], [/^V-LOC 90/, "V-LOC 90"], [/ETHIBOND/, "ETHIBOND"],
    [/^PDS (?:1|II VIO)/, "PDS"], [/ZIP SONIC/, "ZIP SONIC"], [/SKIN STAPLER/, "SKIN STAPLER"],
    [/THREADED K-WIRE/, "THREADED K-WIRE"], [/K-WIRE/, "K-WIRE"], [/STEINMANN PIN/, "STEINMANN PIN"],
    [/ROLL WIRE/, "ROLL WIRE"], [/^OS SPLINT/, "OS SPLINT"], [/QPLINT-SHORT ARM/, "QPLINT SHORT ARM"],
    [/QPLINT-LONG ARM/, "QPLINT LONG ARM"], [/QPLINT-SHORT LEG/, "QPLINT SHORT LEG"],
    [/QPLINT-LONG LEG/, "QPLINT LONG LEG"], [/ALUMINUM SPLINT/, "ALUMINUM SPLINT"], [/BAROVAC/, "BAROVAC"],
    [/CROWN TROCAR/, "CROWN TROCAR"], [/LAPORT-E/, "LAPORT-E"], [/ENDOGARD/, "ENDOGARD"],
    [/LAP BAG/, "LAP BAG"], [/LAPLOOP/, "LAPLOOP"], [/VASOCLIP/, "VASOCLIP"],
    [/SOUND REACH/, "SOUND REACH"], [/SONICURE/, "SONICURE"], [/GLOVE PORT/, "GLOVE PORT"],
    [/ANASTOCLIP CLOSURE SYSTEM/, "ANASTOCLIP"], [/^OP SITE /, "OP SITE"], [/OPSITE POST-OP/, "OPSITE POST-OP"],
    [/COBAN /, "COBAN"], [/TEGADERM/, "TEGADERM"], [/슈퍼포아/, "슈퍼포아"],
    [/DUAL PATTY/, "DUAL PATTY"], [/SURGI CHITO/, "SURGI CHITO"], [/COLTRIX TENDOREGEN/, "COLTRIX TENDOREGEN"],
    [/HYAGEN/, "HYAGEN"], [/토니밴드/, "토니밴드"], [/SCORPION NEEDLE/, "SCORPION NEEDLE"],
    [/CEMEX/, "CEMEX"], [/SIMPLEX/, "SIMPLEX"], [/DOUJET/, "DOUJET"],
    [/대한리도카인/, "리도카인"], [/티씰/, "티씰"], [/타코실/, "타코실"],
    [/대한멸균생리식염수/, "멸균생리식염수"], [/노보시스/, "노보시스"]
  ];
  return familyRules.find(([pattern]) => pattern.test(upper))?.[1] || "";
};
const prescriptionSectionForGroup = (group) => ({
  "수술팩": "수술팩·행위료",
  "Suture material": "봉합사",
  "GS": "GS",
  "URO": "URO",
  "약물": "약물"
}[group] || "공통재료");
const prescriptionMaterialSortValue = (item) => {
  const managed = Number(item?.sortOrder);
  if (Number.isFinite(managed)) return managed;
  const paper = Number(item?.paperOrder);
  return Number.isFinite(paper) ? (paper + 1) * 10 : Number.MAX_SAFE_INTEGER;
};
const effectivePrescriptionMaterials = ({ includeInactive = false } = {}) => {
  const records = prescriptionSettingRecords();
  const byId = new Map(records.map((record) => [String(record.id || ""), record]));
  const base = prescriptionBaseCatalog().map((material) => {
    const settingsId = prescriptionBaseSettingId(material.name);
    const override = byId.get(settingsId) || {};
    const managedGroup = PRESCRIPTION_MATERIAL_GROUPS.includes(override.group)
      ? override.group
      : inferredPrescriptionMaterialGroup(material);
    const managedFamily = Object.prototype.hasOwnProperty.call(override, "family")
      ? String(override.family || "").trim()
      : inferredPrescriptionSizeFamily(material);
    return {
      ...material,
      name: override.name || material.name,
      code: override.code || '',
      aliases: [...new Set([material.name, ...(material.aliases || []), ...(override.aliases || [])])],
      linkedProductId: override.linkedProductId || '',
      inventoryMode: override.inventoryMode || '',
      settingsId,
      custom: false,
      active: override.active !== false,
      managedGroup,
      managedFamily,
      sortOrder: Number.isFinite(Number(override.sortOrder)) ? Number(override.sortOrder) : prescriptionMaterialSortValue(material)
    };
  });
  const custom = records.filter((record) => record?.custom && record?.name).map((record) => ({
    name: String(record.name).trim(),
    linkedProductId: record.linkedProductId || '',
    inventoryMode: record.inventoryMode || '',
    section: record.section || prescriptionSectionForGroup(record.group),
    aliases: record.aliases || [],
    code: record.code || '',
    settingsId: record.id,
    custom: true,
    active: record.active !== false,
    managedGroup: PRESCRIPTION_MATERIAL_GROUPS.includes(record.group) ? record.group : "일반재료",
    managedFamily: String(record.family || "").trim(),
    sortOrder: prescriptionMaterialSortValue(record)
  }));
  return [...base, ...custom]
    .filter((item) => includeInactive || item.active)
    .sort((left, right) => {
      const groupDelta = PRESCRIPTION_MATERIAL_GROUPS.indexOf(left.managedGroup) - PRESCRIPTION_MATERIAL_GROUPS.indexOf(right.managedGroup);
      if (groupDelta) return groupDelta;
      return prescriptionMaterialSortValue(left) - prescriptionMaterialSortValue(right) || alphaFirstCompare(left.name, right.name);
    });
};
const applyPrescriptionSettingChanges = (targetState, changes) => {
  const byId = new Map(prescriptionSettingRecords(targetState).map((record) => [String(record.id || ""), { ...record }]));
  changes.forEach((change) => {
    if (!change?.id) return;
    const current = byId.get(String(change.id)) || { id: change.id };
    byId.set(String(change.id), { ...current, ...change });
  });
  targetState.prescriptionMaterialSettings = Array.from(byId.values());
};

const setStatus = (message, type = "ok") => {
  status.textContent = message;
  status.className = type;
};

const isUseEntryProtected = () => currentView === "use" && (useEntryDirty || ocsModule?.isDirty());
const isEditEntryProtected = () => currentView === "edit" && (editEntryDirty || ocsModule?.isDirty());
const isProductFormProtected = () => currentView === "settings" && ((currentSettingsView === "products" && productFormDirty) || (["doctors", "surgeries"].includes(currentSettingsView) && departmentsModule?.isDirty()));
const isPrescriptionSettingsProtected = () => currentView === "settings" && ((currentSettingsView === "prescriptions" && prescriptionSettingsDirty) || (currentSettingsView === "patterns" && prescriptionAdminModule?.isDirty()));
const isMorningCountProtected = () => currentView === "morningcount" && morningCountDirty;

const renderOrDeferForUseEntry = (message = "새 데이터가 들어왔습니다. 입력 중인 사용입력을 보호하고 있습니다.") => {
  if (storageAdminModule?.isDirty() || isUseEntryProtected() || isEditEntryProtected() || isProductFormProtected() || isPrescriptionSettingsProtected() || isMorningCountProtected() || (['purchase','morningcount'].includes(currentView) && purchaseModule?.isDirty())) {
    deferredUseEntryRender = true;
    setStatus(message, "ok");
    return false;
  }
  render();
  return true;
};

const userStorageKey = "orInventoryUser";

const clearStoredUser = () => {
  verifiedActor = null;
  for (const storageName of ["sessionStorage", "localStorage"]) {
    try {
      window[storageName]?.removeItem(userStorageKey);
    } catch (error) {
      console.info(`${storageName} user clear failed`, error);
    }
  }
};

const readUseEntryAutosave = () => {
  try {
    const raw = localStorage.getItem(useEntryAutosaveKey());
    if (!raw) return null;
    const payload = JSON.parse(raw);
    if (!payload?.savedAt) return null;
    if (Date.now() - new Date(payload.savedAt).getTime() > useEntryAutosaveMaxAgeMs) {
      localStorage.removeItem(useEntryAutosaveKey());
      return null;
    }
    return payload;
  } catch (error) {
    console.info("use entry autosave read failed", error);
    return null;
  }
};

const writeUseEntryAutosave = (payload) => {
  try {
    localStorage.setItem(useEntryAutosaveKey(), JSON.stringify({
      ...payload,
      savedAt: new Date().toISOString()
    }));
  } catch (error) {
    console.info("use entry autosave write failed", error);
  }
};

const clearUseEntryAutosave = () => {
  try {
    localStorage.removeItem(useEntryAutosaveKey());
  } catch (error) {
    console.info("use entry autosave clear failed", error);
  }
};

const resetUseEntryProtection = ({ clearAutosave = true } = {}) => {
  useEntryDirty = false;
  deferredUseEntryRender = false;
  if (clearAutosave) clearUseEntryAutosave();
};

const currentAuditUser = () => verifiedActor ? { ...verifiedActor } : null;

const auditCreateFields = () => {
  const user = currentAuditUser();
  return user ? { createdBy: user, createdByName: user.name } : {};
};

const auditUpdateFields = () => {
  const user = currentAuditUser();
  return user ? { updatedBy: user, updatedByName: user.name } : {};
};

const currentUserRole = () => currentAuditUser()?.role || "";
const allowedViews = () => new Set(roleAllowedViews[currentUserRole()] || []);
const canOpenView = (view) => allowedViews().has(view);
const canEditUsage = () => ["admin", "manager", "staff"].includes(currentUserRole());
const canDeleteUsage = () => ["admin", "manager"].includes(currentUserRole());
const isTodayUsage = (usage) => (usage?.date || "") === today();
const canModifyUsageRecord = (usage) => canEditUsage() && (isTodayUsage(usage) || currentUserRole() === "admin");
const canDeleteUsageRecord = (usage) => canDeleteUsage() && (isTodayUsage(usage) || currentUserRole() === "admin");
const usagePastLockMessage = (usage) => isTodayUsage(usage)
  ? ""
  : "당일이 아닌 사용내역은 관리자만 수정·삭제할 수 있습니다.";
const canManageReceipts = () => ["admin", "manager"].includes(currentUserRole());
const canRegisterNonpayReceipts = () => ["admin", "manager", "receiver"].includes(currentUserRole());
const canManageLandingReceipts = () => ["admin", "manager"].includes(currentUserRole());
const canManageSettings = () => ["admin", "manager"].includes(currentUserRole());
const authShellUrl = "./auth_shell.html";

const showFramedAuthBlock = (message = "로그인이 필요합니다.") => {
  document.body.innerHTML = `
    <main style="min-height:100vh;display:grid;place-items:center;padding:18px;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f5f7fb;color:#122033;">
      <section style="width:min(420px,100%);padding:22px;border:1px solid #dbe7f5;border-radius:14px;background:#fff;box-shadow:0 12px 32px rgba(22,39,74,.08);">
        <h1 style="margin:0 0 8px;font-size:20px;">${escapeHtml(message)}</h1>
        <p style="margin:0;color:#667085;font-weight:800;line-height:1.45;">로그인 화면에서 다시 접속해 주세요.</p>
      </section>
    </main>
  `;
};

const redirectToLogin = (message) => {
  clearStoredUser();
  try {
    if (window.self === window.top) {
      window.location.replace(authShellUrl);
    } else {
      showFramedAuthBlock(message);
    }
  } catch (error) {
    showFramedAuthBlock(message);
  }
  return false;
};

const ensureLocalSession = () => currentAuditUser() || redirectToLogin("로그인이 필요합니다.");

const logoutToAuthShell = async () => {
  clearStoredUser();
  if (appAuth) await authSdk.signOut(appAuth);
  try {
    window.top.location.replace(authShellUrl);
  } catch (error) {
    window.location.replace(authShellUrl);
  }
};

sessionControls?.addEventListener("click", (event) => {
  if (event.target.closest("[data-session-account]")) {
    try {
      window.parent.postMessage({ type: "orInventoryOpenAccountDialog" }, window.location.origin);
    } catch (error) {
      console.info("계정관리 요청 실패", error);
    }
    return;
  }
  if (event.target.closest("[data-session-logout]")) logoutToAuthShell();
});

const renderSessionControls = () => {
  if (!sessionControls) return;
  const user = currentAuditUser();
  if (!user) {
    sessionControls.innerHTML = "";
    return;
  }
  const roleLabel = roleLabels[user.role] || user.role || "";
  sessionControls.innerHTML = `
    <span class="session-user" title="${escapeHtml(roleLabel)}">${escapeHtml(user.name || user.loginId)} · ${escapeHtml(roleLabel)}</span>
    ${user.role === "admin" ? `<button class="session-account" type="button" data-session-account>계정관리</button>` : ""}
    <button class="session-logout" type="button" data-session-logout>로그아웃</button>
  `;
};

const verifySessionUser = async () => {
  await appAuth.authStateReady();
  const user = appAuth.currentUser;
  if (!user || !user.emailVerified) return redirectToLogin('업무 이메일 확인이 필요합니다.');
  const profileRef = doc(db, 'staffAccess', user.uid);
  const accepts = data => data?.active === true && data.email === user.email &&
    typeof data.id === 'string' && data.id.length > 0 && Object.hasOwn(roleAllowedViews, data.role);
  const snap = await getDocFromServer(profileRef);
  const profile = snap.data();
  if (!accepts(profile)) return redirectToLogin('직원 계정 승인이 필요합니다.');
  verifiedActor = { id:profile.id, loginId:profile.loginId, name:profile.name, role:profile.role };
  authSdk.onAuthStateChanged(appAuth, next => {
    if (next?.uid !== user.uid) redirectToLogin('다시 로그인해 주세요.');
  });
  onSnapshot(profileRef, changed => {
    const next = changed.data();
    if (!accepts(next) || next.id !== profile.id || next.role !== profile.role) redirectToLogin('직원 권한이 변경되었습니다.');
  }, () => redirectToLogin('직원 권한을 다시 확인해 주세요.'));
  return true;
};

const ensureCurrentViewAllowed = () => {
  const visibleMenus = menus.filter(([key]) => canOpenView(key));
  if (!visibleMenus.length) return redirectToLogin("권한이 없습니다.");
  if (!canOpenView(currentView)) currentView = visibleMenus[0][0];
  if (currentView === "settings" && !canManageSettings()) currentView = visibleMenus[0][0];
  if (currentView === "edit" && !canEditUsage()) currentView = visibleMenus[0][0];
  return true;
};

// 같은 날 같은 방의 방 마감 기록이 중복되면(동시 저장 등) 최신 것만 남긴다 — 이중 차감 방지.
const dedupeRoomRefills = (refills = []) => {
  const byKey = new Map();
  refills.forEach((refill) => {
    if (!refill) return;
    const key = `${refill.date || ""}::${String(refill.room || "")}`;
    const current = byKey.get(key);
    const nextTime = String(refill.updatedAt || refill.createdAt || "");
    const currentTime = String(current?.updatedAt || current?.createdAt || "");
    if (!current || nextTime >= currentTime) byKey.set(key, refill);
  });
  return Array.from(byKey.values());
};

// 같은 날짜의 아침 실사 기록이 중복되면(동시 저장 등) 품목 단위로 병합한다 — 나중 입력(at)이 이긴다.
const dedupeMorningCounts = (counts = []) => {
  const byDate = new Map();
  counts.forEach((record) => {
    if (!record) return;
    const key = record.date || "";
    const current = byDate.get(key);
    if (!current) {
      byDate.set(key, { ...record, items: [...(record.items || [])] });
      return;
    }
    const nextTime = String(record.updatedAt || record.createdAt || "");
    const currentTime = String(current.updatedAt || current.createdAt || "");
    const base = nextTime >= currentTime ? { ...record } : { ...current };
    const byProduct = new Map();
    [...(current.items || []), ...(record.items || [])].forEach((item) => {
      if (!item) return;
      const productKey = String(item.productId || "");
      const existing = byProduct.get(productKey);
      if (!existing || String(item.at || "") >= String(existing.at || "")) byProduct.set(productKey, item);
    });
    base.items = Array.from(byProduct.values());
    base.createdAt = [current.createdAt, record.createdAt].filter(Boolean).sort()[0] || base.createdAt;
    byDate.set(key, base);
  });
  return Array.from(byDate.values());
};

const normalizeState = (data) => ({
  ...blankState(),
  ...data,
  products: Array.isArray(data?.products) ? data.products : [],
  doctors: Array.isArray(data?.doctors) ? data.doctors : [],
  surgeries: Array.isArray(data?.surgeries) ? data.surgeries : [],
  receipts: Array.isArray(data?.receipts) ? data.receipts : [],
  usages: Array.isArray(data?.usages) ? data.usages : [],
  roomRefills: dedupeRoomRefills(Array.isArray(data?.roomRefills) ? data.roomRefills : []),
  morningCounts: dedupeMorningCounts(Array.isArray(data?.morningCounts) ? data.morningCounts : []),
  usageRules: Array.isArray(data?.usageRules) ? data.usageRules : [],
  purchaseRequests: Array.isArray(data?.purchaseRequests) ? data.purchaseRequests : [],
  ocsCatalog: Array.isArray(data?.ocsCatalog) ? data.ocsCatalog : [],
  prescriptionPatternSettings: Array.isArray(data?.prescriptionPatternSettings) ? data.prescriptionPatternSettings : [],
  prescriptionMaterialSettings: Array.isArray(data?.prescriptionMaterialSettings) ? data.prescriptionMaterialSettings : [],
  hiddenLowProductIds: Array.isArray(data?.hiddenLowProductIds) ? data.hiddenLowProductIds : [],
  backupVersions: Array.isArray(data?.backupVersions) ? data.backupVersions : []
});

const PRODUCT_CATEGORIES = ["비급여", "PURCHASE", "약물", "인체조직", "ANCHOR", "URO_LANDING", "GS_LANDING", "IMPLANT"];
// 환자정보 대신 비식별 케이스 번호(수술실-순서, 예: "1-1")를 쓴다.
const CASE_ROOM_COUNT = 10;
const caseRoomText = (item) => String(item?.caseRoom || "").trim();
const caseOrderText = (item) => String(item?.caseOrder || "").trim();
const caseLabel = (item) => (caseRoomText(item) && caseOrderText(item))
  ? `${caseRoomText(item)}-${caseOrderText(item)}`
  : "";
// 기존 호출부 호환용: 화면에 보이는 "식별 표시"는 이제 케이스 번호다.
const patientIdText = (usage) => caseLabel(usage);
const patientDisplayName = (usage) => caseLabel(usage) || "케이스 미지정";
const caseNumberValidationMessage = (room, order) => {
  const r = Number(room);
  const o = Number(order);
  if (!Number.isInteger(r) || r < 1 || r > CASE_ROOM_COUNT) return `수술실은 1~${CASE_ROOM_COUNT}번 중에서 선택해 주세요.`;
  if (!Number.isInteger(o) || o < 1 || o > 99) return "오늘 순서는 1~99 사이 숫자로 입력해 주세요.";
  return "";
};
const canAssignImplantPatientNo = () => getImplantsModule().canAssignImplantPatientNo();
const canEditImplantPatientNo = () => getImplantsModule().canEditImplantPatientNo();
const implantRecordsForUsage = (usageId) => sortImplantRecords(implantRecords.filter((record) => sameId(record.usageId, usageId)));
const pendingUsagesOpen = () => pendingUsages
  .filter((item) => (item.status || "pending") === "pending")
  .sort((a, b) => String(b.updatedAt || b.createdAt || "").localeCompare(String(a.updatedAt || a.createdAt || "")));
const pendingUsageById = (id) => pendingUsages.find((item) => sameId(item.id, id));
const isImplantEditUnlocked = (record) => getImplantsModule().isImplantEditUnlocked(record);
const isImplantLedgerClosed = (record) => getImplantsModule().isImplantLedgerClosed(record);
const implantLockLabel = (record) => getImplantsModule().implantLockLabel(record);
const implantEditLockMessage = (record) => getImplantsModule().implantEditLockMessage(record);
const canModifyImplantRecord = (record) => {
  if (!canEditUsage()) return false;
  if (currentUserRole() === "admin") return true;
  if (isImplantLedgerClosed(record)) return false;
  const linkedUsage = state.usages.find((usage) => sameId(usage.id, record?.usageId));
  if (linkedUsage) return isTodayUsage(linkedUsage);
  return implantRecordDate(record) === today();
};
const implantVendorById = (id) => implantVendors.find((item) => sameId(item.id, id));
const implantVendorNameAliases = {
  "다림티센": "다림티센(써지가이드)",
  "와이즈메디칼": "와이즈 메디칼",
  "GSMedical": "GS Medical",
  "루모스메디칼": "루모스메디컬"
};
const compactVendorName = (value) => normalizedName(value).replace(/[\s\-_.&()（）,，]/g, "");
const findImplantVendorByName = (name = "") => {
  const key = normalizedName(name);
  if (!key) return null;
  const exact = implantVendors.find((vendor) => normalizedName(vendor.name) === key);
  if (exact) return exact;
  const aliasName = Object.entries(implantVendorNameAliases)
    .find(([alias]) => normalizedName(alias) === key)?.[1];
  if (aliasName) {
    const aliasVendor = implantVendors.find((vendor) => normalizedName(vendor.name) === normalizedName(aliasName));
    if (aliasVendor) return aliasVendor;
  }
  const compactKey = compactVendorName(name);
  const compactMatches = implantVendors.filter((vendor) => compactVendorName(vendor.name) === compactKey);
  if (compactMatches.length === 1) return compactMatches[0];
  const loose = implantVendors.filter((vendor) => {
    const vendorKey = normalizedName(vendor.name);
    return vendorKey && (vendorKey.includes(key) || key.includes(vendorKey));
  });
  return loose.length === 1 ? loose[0] : null;
};
const implantVendorOptions = (selectedId = "") => {
  const vendors = implantVendors.slice().sort((a, b) => alphaFirstCompare(a.name, b.name));
  return `
    <option value="">업체 선택</option>
    ${vendors.map((item) => `<option value="${escapeHtml(item.id)}" ${sameId(item.id, selectedId) ? "selected" : ""}>${escapeHtml(item.name)}${item.active === false ? " · 발송 정지" : ""}</option>`).join("")}
    <option value="__custom__" ${selectedId === "__custom__" ? "selected" : ""}>직접 입력</option>
  `;
};
const productCompanySelectValue = (selectedName = "", selectedId = "") => {
  if (selectedId && implantVendorById(selectedId)) return selectedId;
  const matched = findImplantVendorByName(selectedName);
  return matched?.id || String(selectedName || "").trim();
};
const productCompanyOptions = (selectedName = "", selectedId = "") => {
  const selected = String(selectedName || "").trim();
  const selectedValue = productCompanySelectValue(selected, selectedId);
  const vendors = implantVendors.slice().sort((a, b) => alphaFirstCompare(a.name, b.name));
  const hasSelected = !selected || vendors.some((vendor) => sameId(vendor.id, selectedValue));
  return `
    <option value="">업체 선택</option>
    ${!hasSelected ? `<option value="${escapeHtml(selected)}" selected>${escapeHtml(selected)} · 기존 업체</option>` : ""}
    ${vendors.map((vendor) => `<option value="${escapeHtml(vendor.id || "")}" ${sameId(vendor.id, selectedValue) ? "selected" : ""}>${escapeHtml(vendor.name || "업체명 없음")}${vendor.active === false ? " · 발송 정지" : ""}</option>`).join("")}
  `;
};
const productNeedsImplantLedger = (product) => getImplantsModule().productNeedsImplantLedger(product);
const implantVendorSelectionForProduct = (product = {}) => getImplantsModule().implantVendorSelectionForProduct(product);
const implantVendorSelectionForCompany = (company = "") => getImplantsModule().implantVendorSelectionForCompany(company);
const implantDraftVendorName = (draft = {}) => getImplantsModule().implantDraftVendorName(draft);
const mergeImplantDescriptionLines = (left = "", right = "") => getImplantsModule().mergeImplantDescriptionLines(left, right);
const implantVendorEntriesMatch = (left = {}, right = {}) => getImplantsModule().implantVendorEntriesMatch(left, right);
const findImplantEntryByVendorTarget = (entries = [], target = {}) => getImplantsModule().findImplantEntryByVendorTarget(entries, target);
const implantRowHasContent = (row = {}) => getImplantsModule().implantRowHasContent(row);
const implantDraftHasManualContent = (draft = {}) => getImplantsModule().implantDraftHasManualContent(draft);
const implantDraftCanAutoUpdateDescription = (draft = {}) => getImplantsModule().implantDraftCanAutoUpdateDescription(draft);
const implantDraftAutoDescription = (items = []) => getImplantsModule().implantDraftAutoDescription(items);
const implantVendorTargetsFromUseItems = (items = []) => getImplantsModule().implantVendorTargetsFromUseItems(items);
const implantRecordDate = (record) => record?.surgeryDate || String(record?.createdAt || "").slice(0, 10) || "";
const implantPatientNoText = (record) => String(record?.patientNo || "").trim();
const implantPatientNoSortValue = (record) => {
  const value = Number.parseInt(implantPatientNoText(record), 10);
  return Number.isFinite(value) && value > 0 ? value : 999999;
};
const sortImplantRecords = (records) => records.slice().sort((a, b) =>
  alphaFirstCompare(implantRecordDate(a), implantRecordDate(b)) ||
  implantPatientNoSortValue(a) - implantPatientNoSortValue(b) ||
  alphaFirstCompare(a.surgeryTime || "", b.surgeryTime || "") ||
  alphaFirstCompare(a.createdAt || "", b.createdAt || "")
);
const auditUserText = (item) => {
  const roleTokens = new Set(["staff", "receiver", "manager", "admin", "일반사용자", "일반 사용자", "입고담당자", "책임사용자", "책임/입고 담당", "관리자"]);
  const candidates = [
    item?.createdByName,
    item?.createdBy?.name,
    item?.createdBy?.loginId
  ];
  for (const raw of candidates) {
    const value = String(raw || "").trim();
    if (!value) continue;
    if (roleTokens.has(value)) continue;
    return value;
  }
  return "";
};
const auditRoleLabel = (item) => ({
  admin: "관리자",
  manager: "책임사용자",
  receiver: "입고담당자",
  staff: "일반사용자"
}[item?.createdBy?.role] || item?.createdBy?.role || "");
const auditTimeText = (item) => formatDateTime(item?.createdAt || item?.updatedAt || item?.date || "");
const auditMetaHtml = (item, label = "입력") => `
  <span>${label}자: ${escapeHtml(auditUserText(item) || "-")}</span>
  <span>${label}시각: ${escapeHtml(auditTimeText(item))}</span>
`;
const receiptDateValue = (receipt) => receipt?.date || String(receipt?.createdAt || receipt?.updatedAt || "").slice(0, 10) || "";
const receiptStockDelta = (receipt) => {
  if (receipt?.type === "landingCancelled") return 0;
  const qty = num(receipt?.qty);
  return receipt?.type === "loan" ? -qty : qty;
};
const receiptProduct = (receipt) => productById(receipt?.productId);
const receiptProductName = (receipt) => receiptProduct(receipt)?.name || receipt?.productName || "삭제된 제품";
const receiptProductMeta = (receipt) => {
  const product = receiptProduct(receipt);
  return [
    productCategoryLabel(product?.category || receipt?.category || ""),
    product?.company || receipt?.company || "",
    product?.subcategory || receipt?.subcategory || ""
  ].filter(Boolean).join(" · ");
};
const receiptTypeLabel = (receipt) => {
  if (receipt?.type === "purchase" && (receiptProduct(receipt)?.category || receipt.category) === "약물") return "약물";
  if (receipt?.type === "purchase") return "구매재료";
  if (receipt?.type === "landing") return "랜딩";
  if (receipt?.type === "landingCarryover") return "이월 랜딩";
  if (receipt?.type === "landingCancelled") return "랜딩 취소";
  if (receipt?.type === "loan") return "타부서 대여";
  return "비급여";
};
const receiptSortValue = (receipt) => {
  const value = receipt?.createdAt || receipt?.updatedAt || receipt?.date || "";
  const time = new Date(value).getTime();
  return Number.isNaN(time) ? 0 : time;
};
const receiptHistoryTypeMatches = (receipt, type = "") => {
  if (type === "medication") return receipt?.type === "purchase" && (receiptProduct(receipt)?.category || receipt.category) === "약물";
  if (type === "purchase") return receipt?.type === "purchase" && (receiptProduct(receipt)?.category || receipt.category) !== "약물";
  if (type === "landing") return ["landing", "landingCarryover", "landingCancelled"].includes(receipt?.type);
  if (type === "loan") return receipt?.type === "loan";
  if (type === "nonpay") return !receipt?.type || receipt?.type === "nonpay";
  return true;
};
const filteredReceipts = (start = "", end = "", query = "", type = "") => {
  const normalizedQuery = normalizedName(query || "");
  return state.receipts
    .filter((receipt) => {
      if (!receiptHistoryTypeMatches(receipt, type)) return false;
      const date = receiptDateValue(receipt);
      if ((start || end) && !inDateRange(date, start, end)) return false;
      if (!normalizedQuery) return true;
      return normalizedName(receiptProductName(receipt)).includes(normalizedQuery);
    })
    .slice()
    .sort((a, b) => receiptSortValue(b) - receiptSortValue(a) || alphaFirstCompare(b.date, a.date));
};
const warningQtyFromBase = (value) => {
  const qty = num(value);
  if (qty <= 1) return 0;
  return Math.max(1, Math.ceil(qty * 0.2));
};
const parseSeedProducts = () => seedProductsText.split("\n").map((line) => {
  const [category, name, company, subcategory, landingQty, warningStock] = line.split("\t");
  const baseQty = num(landingQty) || num(warningStock);
  return {
    category,
    name,
    company,
    subcategory,
    stock: baseQty,
    baseStock: baseQty,
    landingQty: num(landingQty),
    warningStock: warningQtyFromBase(baseQty)
  };
});
const productKey = (item) => [
  normalizedName(productCategory(item.category)),
  normalizedName(item.company),
  normalizedName(item.subcategory || item.type),
  normalizedName(item.name)
].join("::");
const productLooseKey = (item) => [
  normalizedName(productCategory(item.category)),
  normalizedName(item.name)
].join("::");

const mergeSeedList = (items, seedNames) => {
  const existing = new Set(items.map((item) => normalizedName(item.name)));
  const additions = seedNames
    .map((name) => name.trim())
    .filter((name) => name && !existing.has(normalizedName(name)))
    .map((name) => ({ id: uid(), name }));
  return additions.length ? { items: [...items, ...additions], added: additions.length } : { items, added: 0 };
};

const inferSurgeryDepartment = (name) => {
  const text = normalizedName(name);
  const osTerms = ["a/s", "shoulder", "knee", "ankle", "elbow", "orif", "debri", "repair", "recon", "tsra", "tara", "tkra", "uka", "thra", "bhr", "removal"];
  return osTerms.some((term) => text.includes(term)) ? "OS" : "NS";
};

const surgeryKey = (item) => `${normalizedName(item.department || inferSurgeryDepartment(item.name))}::${normalizedName(item.name)}`;

const normalizeLegacyMasters = () => {
  state.doctors = state.doctors
    .map((item) => ({ ...item, name: String(item.name || "").trim().toUpperCase() }))
    .filter((item) => item.name && !defaultDepartmentOnlyNames.includes(item.name));

  const asChildNames = new Map([
    ["shoulder", "A/S Shoulder"],
    ["knee", "A/S Knee"],
    ["ankle", "A/S Ankle"],
    ["elbow", "A/S Elbow"]
  ]);
  state.surgeries = state.surgeries.map((item) => {
    const fixedName = asChildNames.get(normalizedName(item.name)) || item.name;
    return {
      ...item,
      name: fixedName,
      department: departmentCode(item.department) || inferSurgeryDepartment(fixedName)
    };
  });
  const seenSurgeries = new Set();
  state.surgeries = state.surgeries.filter((item) => {
    const key = surgeryKey(item);
    if (seenSurgeries.has(key)) return false;
    seenSurgeries.add(key);
    return true;
  });

  state.products = state.products.map((item) => {
    const category = productCategory(item.category);
    const landingQty = num(item.landingQty);
    const baseQty = num(item.stock) || landingQty || num(item.warningStock);
    return {
      ...item,
      category,
      company: category === "비급여" ? "" : String(item.company || "").trim(),
      subcategory: category === "ANCHOR" ? String(item.subcategory || item.type || "").trim() : "",
      landingQty,
      baseStock: item.baseStock,
      warningStock: num(item.warningStock) || warningQtyFromBase(baseQty),
      vendorManaged: category === "인체조직" && Boolean(item.vendorManaged)
    };
  });
  const seenProducts = new Set();
  state.products = state.products.filter((item) => {
    const key = productKey(item);
    if (seenProducts.has(key)) return false;
    seenProducts.add(key);
    return true;
  });
};

const addSeedMasters = () => {
  normalizeLegacyMasters();
  const doctors = mergeSeedList(state.doctors, seedDoctors);
  const existingSurgeries = new Set(state.surgeries.map(surgeryKey));
  const surgeryAdditions = seedSurgeries
    .filter((item) => !existingSurgeries.has(surgeryKey(item)))
    .map((item) => ({ id: uid(), ...item }));
  state.doctors = doctors.items;
  state.surgeries = [...state.surgeries, ...surgeryAdditions];
  const existingProducts = new Map(state.products.map((item) => [productKey(item), item]));
  const existingProductsLoose = new Map(state.products.map((item) => [productLooseKey(item), item]));
  let updatedProducts = 0;
  const productAdditions = [];
  parseSeedProducts().forEach((seed) => {
    const exact = existingProducts.get(productKey(seed));
    const loose = existingProductsLoose.get(productLooseKey(seed));
    if (exact || loose) {
      const target = exact || loose;
      if (!target) return;
      const next = {
        ...target,
        company: seed.company,
        subcategory: seed.subcategory,
        stock: target.stock,
        baseStock: Number.isFinite(Number(target.baseStock)) ? Number(target.baseStock) : seed.baseStock,
        landingQty: num(target.landingQty) || seed.landingQty,
        warningStock: num(target.warningStock) || seed.warningStock
      };
      if (JSON.stringify(target) !== JSON.stringify(next)) {
        Object.assign(target, next);
        updatedProducts += 1;
      }
      return;
    }
    productAdditions.push({ id: uid(), ...seed });
  });
  state.products = [...state.products, ...productAdditions];
  return doctors.added + surgeryAdditions.length + productAdditions.length + updatedProducts;
};

const productMovementCounts = () => {
  const used = new Map();
  const received = new Map();
  state.usages.forEach((usage) => {
    (usage.productIds || []).forEach((id) => {
      if (isVendorManagedProduct(productById(id))) return;
      used.set(id, (used.get(id) || 0) + 1);
    });
  });
  // 방 마감 보충 기록: 채운 수량 = 그날 그 방의 비급여 사용량으로 집계한다.
  (state.roomRefills || []).forEach((refill) => {
    (refill.items || []).forEach((item) => {
      if (isVendorManagedProduct(productById(item.productId))) return;
      used.set(item.productId, (used.get(item.productId) || 0) + Math.max(0, num(item.qty)));
    });
  });
  state.receipts.forEach((receipt) => {
    received.set(receipt.productId, (received.get(receipt.productId) || 0) + receiptStockDelta(receipt));
  });
  return { used, received };
};

const reconcileProductStocks = () => {
  const { used, received } = productMovementCounts();
  const seedByKey = new Map(parseSeedProducts().map((item) => [productKey(item), item]));
  const seedByLooseKey = new Map(parseSeedProducts().map((item) => [productLooseKey(item), item]));
  let changed = 0;
  state.products = state.products.map((product) => {
    const seed = seedByKey.get(productKey(product)) || seedByLooseKey.get(productLooseKey(product));
    const productUsed = used.get(product.id) || 0;
    const productReceived = received.get(product.id) || 0;
    const baseStock = Number.isFinite(Number(product.baseStock))
      ? Number(product.baseStock)
      : seed
        ? num(seed.baseStock)
        : num(product.stock) - productReceived + productUsed;
    const next = {
      ...product,
      baseStock,
      stock: Math.max(0, baseStock + productReceived - productUsed)
    };
    if (num(product.baseStock) !== num(next.baseStock) || num(product.stock) !== num(next.stock)) changed += 1;
    return next;
  });
  return changed;
};



const itemTimestamp = (item, fallback = "") => String(item?.updatedAt || item?.createdAt || fallback || "");

const mergeArrayById = (remoteItems = [], localItems = [], fallbackRemote = "", fallbackLocal = "") => {
  const merged = new Map();
  remoteItems.forEach((item) => {
    if (!item?.id) return;
    merged.set(item.id, item);
  });
  localItems.forEach((item) => {
    if (!item?.id) return;
    const current = merged.get(item.id);
    if (!current) {
      merged.set(item.id, item);
      return;
    }
    const localTime = itemTimestamp(item, fallbackLocal);
    const remoteTime = itemTimestamp(current, fallbackRemote);
    if (localTime >= remoteTime) merged.set(item.id, { ...current, ...item });
  });
  return Array.from(merged.values());
};

const mergeStates = (remoteData, localData) => {
  const remote = normalizeState(remoteData || {});
  const local = normalizeState(localData || {});
  const merged = normalizeState({
    ...remote,
    updatedAt: new Date().toISOString(),
    products: mergeArrayById(remote.products, local.products, remote.updatedAt, local.updatedAt),
    doctors: mergeArrayById(remote.doctors, local.doctors, remote.updatedAt, local.updatedAt),
    surgeries: mergeArrayById(remote.surgeries, local.surgeries, remote.updatedAt, local.updatedAt),
    receipts: mergeArrayById(remote.receipts, local.receipts, remote.updatedAt, local.updatedAt),
    usages: mergeArrayById(remote.usages, local.usages, remote.updatedAt, local.updatedAt),
    roomRefills: mergeArrayById(remote.roomRefills || [], local.roomRefills || [], remote.updatedAt, local.updatedAt),
    morningCounts: dedupeMorningCounts([
      ...mergeArrayById(remote.morningCounts || [], local.morningCounts || [], remote.updatedAt, local.updatedAt)
    ]),
    usageRules: mergeArrayById(remote.usageRules, local.usageRules, remote.updatedAt, local.updatedAt),
    purchaseRequests: mergeArrayById(remote.purchaseRequests, local.purchaseRequests, remote.updatedAt, local.updatedAt),
    // OCS 목록은 거래 저장 안에서 최신 목록에 추가한다. 오래된 단말의 목록으로 덮어쓰지 않는다.
    ocsCatalog: remote.ocsCatalog,
    prescriptionPatternSettings: mergeArrayById(remote.prescriptionPatternSettings, local.prescriptionPatternSettings, remote.updatedAt, local.updatedAt),
    prescriptionMaterialSettings: mergeArrayById(remote.prescriptionMaterialSettings, local.prescriptionMaterialSettings, remote.updatedAt, local.updatedAt),
    backupVersions: mergeArrayById(remote.backupVersions || [], local.backupVersions || [], remote.updatedAt, local.updatedAt),
    hiddenLowProductIds: [...new Set([...(remote.hiddenLowProductIds || []), ...(local.hiddenLowProductIds || [])])]
  });
  const before = state;
  state = merged;
  reconcileProductStocks();
  const reconciled = normalizeState(state);
  state = before;
  return reconciled;
};

// 성공 시 true, 실패 시 false를 반환한다. 최종저장처럼 저장 성패에 따라
// 후속 파괴 동작(pendingUsages 삭제 등)을 결정해야 하는 호출부가 이 값을 쓴다.
const saveState = async (message = "저장 완료", options = {}) => {
  if (!ref) {
    setStatus("Firebase 연결 전입니다", "error");
    return false;
  }
  savingCount += 1;
  saving = true;
  savingToast(options.savingMessage || "저장 중입니다...");
  state.updatedAt = new Date().toISOString();
  const baseForSave = durableState && window.ORStorageV2.clone(durableState);
  const localForSave = window.ORStorageV2?.clone(state);
  try {
    if (options.prepareWrites && !storageMeta) throw new Error('장부 동시 저장은 분리 저장 전환 후 가능합니다.');
    if (options.requireTransaction && !(runTransaction && db)) throw new Error('안전한 동시 저장 연결이 준비되지 않았습니다. 다시 시도해 주세요.');
    if (storageMeta) {
      const saved = await storageV2.commit(remoteData => {
        const next = window.ORStorageV2.merge(baseForSave, localForSave, remoteData);
        const previousState = state;
        try {
          state = normalizeState(next);
          if (typeof options.apply === 'function') options.apply(state, remoteData);
          reconcileProductStocks();
          state.updatedAt = new Date().toISOString();
          return normalizeState(state);
        } finally { state = previousState; }
      }, {prepareWrites:options.prepareWrites});
      state = normalizeState(saved.state);
      storageMeta = saved.meta;
    } else if (runTransaction && db) {
      const merged = await runTransaction(db, async (transaction) => {
        const serverSnap = await transaction.get(ref);
        const remoteData = serverSnap.exists() ? serverSnap.data() : blankState();
        if (remoteData.storageVersion === 2) throw new Error('저장 구조가 전환되었습니다. 입력 내용을 보관하고 새로고침해 주세요.');
        // 항상 최신 서버 데이터를 읽어 로컬 변경과 병합한다(동시저장 클로버링 방지).
        let nextState = mergeStates(remoteData, state);
        // 삭제·수정처럼 병합만으로는 표현되지 않는 동작(병합은 remote에 남은
        // 항목을 되살린다)은 apply 변환을 최신 서버 상태 위에 덧입힌다.
        if (typeof options.apply === "function") {
          const before = state;
          try {
            state = nextState;
            options.apply(state, remoteData);
            reconcileProductStocks();
            nextState = normalizeState(state);
          } finally { state = before; }
        }
        transaction.set(ref, nextState);
        return nextState;
      });
      state = normalizeState(merged);
    } else {
      if (typeof options.apply === "function") options.apply(state);
      reconcileProductStocks();
      await setDoc(ref, state);
    }
    durableState = window.ORStorageV2.clone(state);
    lastLocalSaveAt = Date.now();
    setStatus(`${message} · 동시저장 보호`, "ok");
    saveDoneToast(options.doneMessage || "저장 완료");
    return true;
  } catch (error) {
    console.error(error);
    setStatus(`저장 실패: ${error.message}`, "error");
    saveErrorToast(`저장 실패: ${error.message}`);
    // 저장 실패 시 낙관적으로 반영했던 로컬 변경을 서버 진실로 되돌린다.
    // 실패한 트랜잭션은 서버를 바꾸지 않았으므로, 재읽기 = 원복이다.
    // (다른 저장이 아직 진행 중이면 그 저장이 끝나며 상태를 정리하므로 건너뛴다.)
    if (getDoc && ref && savingCount <= 1) {
      try {
        const latest = await storageV2.read();
        if (latest) {
          storageMeta = latest.meta;
          state = normalizeState(latest.state);
          durableState = window.ORStorageV2.clone(state);
          reconcileProductStocks();
          if (!options.preserveFormOnFailure) render();
        }
      } catch (rollbackError) {
        console.error(rollbackError);
      }
    }
    return false;
  } finally {
    savingCount = Math.max(0, savingCount - 1);
    saving = savingCount > 0;
  }
};

const renderNav = () => {
  ensureCurrentViewAllowed();
  const renderMenuButtons = (items) => items.filter(([key]) => canOpenView(key)).map(([key, label]) => {
    const active = currentView === key;
    return `<button class="tab${active ? " active" : ""}" data-view="${key}" type="button"${active ? ' aria-current="page"' : ""}>${label}</button>`;
  }).join("");
  const primaryButtons = renderMenuButtons(primaryMenus);
  const secondaryButtons = renderMenuButtons(secondaryMenus);
  nav.innerHTML = `
    ${primaryButtons ? `<div class="nav-group" role="group" aria-label="재고 업무">${primaryButtons}</div>` : ""}
    ${secondaryButtons ? `<div class="nav-group nav-secondary" role="group" aria-label="보조 메뉴">${secondaryButtons}</div>` : ""}
  `;
  nav.querySelectorAll("button").forEach((button) => {
    button.addEventListener("click", () => {
      if (!canOpenView(button.dataset.view) || saving) return;
      if (button.dataset.view !== currentView && (storageAdminModule?.isDirty() || isUseEntryProtected() || isEditEntryProtected() || isProductFormProtected() || isPrescriptionSettingsProtected() || isMorningCountProtected() || (['purchase','morningcount'].includes(currentView) && purchaseModule?.isDirty())) && !confirm('저장하지 않은 입력이 있습니다. 화면을 이동할까요?')) return;
      currentView = button.dataset.view;
      render();
    });
  });
};

let purchaseModule;
const getPurchaseModule = () => purchaseModule ||= window.createPurchaseModule({
  getState: () => state, escapeHtml, today, canManageSettings, canMarkRequested: canRegisterNonpayReceipts, uid, auditUpdateFields, saveState, render, saveDoneToast,
  openCount: () => {currentView = "morningcount";render();}
});
const renderPurchaseOrders = () => getPurchaseModule().render();
const bindPurchaseOrders = () => getPurchaseModule().bind();

const implantRecordViews = new Set(["use", "edit", "history", "receipts"]);
const currentViewNeedsImplantRecords = () => implantRecordViews.has(currentView);
const implantRecordsLoadingHtml = () => `
  <div class="card">
    <h2>임플란트 장부 불러오는 중</h2>
    <p class="helper">장부 사진은 문서 품질 유지를 위해 원본 정보를 보존합니다. 앱 시작 속도를 위해 이 화면에서 필요할 때만 불러옵니다.</p>
  </div>
`;

const ensureImplantRecordsSubscription = () => {
  if (implantRecordsLoaded) return true;
  if (!db || !collection || !onSnapshot) return false;
  if (!implantRecordsUnsubscribe && !implantRecordsLoading) {
    implantRecordsLoading = true;
    implantRecordsUnsubscribe = onSnapshot(collection(db, "implantRecords"), (snapshot) => {
      implantRecords = snapshot.docs.map((item) => ({ id: item.id, ...item.data() }));
      implantRecordsLoaded = true;
      implantRecordsLoading = false;
      // 수정 화면에서 입력 중이면 재렌더를 연기해 편집 내용을 보호한다.
      if (hydrated && currentViewNeedsImplantRecords()) renderOrDeferForUseEntry("임플란트 장부가 갱신됐습니다. 입력 중인 화면을 보호하고 있습니다.");
    }, (error) => {
      console.error(error);
      implantRecordsLoading = false;
      // 연결 오류 시 구독 핸들을 정리해 다음 렌더(화면 이동)에서 자동 재시도한다.
      // 정리하지 않으면 재구독 조건이 막혀 "불러오는 중" 화면이 영구히 남는다.
      if (implantRecordsUnsubscribe) {
        implantRecordsUnsubscribe();
        implantRecordsUnsubscribe = null;
      }
      setStatus(`임플란트 기록 연결 오류: ${error.message} · 화면을 이동하면 다시 시도합니다`, "error");
    });
  }
  return false;
};

const render = () => {
  if (!ensureLocalSession() || !ensureCurrentViewAllowed()) return;
  document.body.classList.toggle("use-view-active", currentView === "use");
  // 랜딩보드의 펼침/접힘 상태를 렌더 직전에 캡처해, 원격 갱신 재렌더에도 유지한다.
  if (currentView === "receipts") captureLandingBoardOpenState();
  // 연결 오류로 끊긴 임플란트 업체·임시저장 대기 구독을 재시도한다(구독 중이면 no-op).
  subscribeImplantCollections();
  renderedDate = today();
  renderSessionControls();
  renderNav();
  const currentLabel = currentView === "edit"
    ? "사용내용 수정"
    : menus.find(([key]) => key === currentView)?.[1] || "업무 현황";
  if (currentViewNeedsImplantRecords() && !ensureImplantRecordsSubscription()) {
    app.innerHTML = `
      <div class="page-head">
        <h2>${escapeHtml(currentLabel)}</h2>
        <div class="page-user">
          <strong>수술실 재고관리</strong><br>
          <span>${escapeHtml(today())}</span>
        </div>
      </div>
      ${implantRecordsLoadingHtml()}
    `;
    bindCommon();
    return;
  }
  const views = {
    dashboard: renderDashboard,
    purchase: renderPurchaseOrders,
    receipts: renderReceipts,
    use: renderUse,
    morningcount: renderMorningCount,
    // 방 마감 이력은 별도 뷰 대신 사용내역 하단의 접힌 카드로 제공한다(관리자·책임사용자만).
    history: () => renderHistory() + (canManageSettings() ? renderRoomCloseHistoryCard() : ""),
    edit: renderEditUsage,
    settings: renderSettings
  };
  app.innerHTML = `
    <div class="page-head">
      <h2>${escapeHtml(currentLabel)}</h2>
      <div class="page-user">
        <strong>수술실 재고관리</strong><br>
        <span>${escapeHtml(today())}</span>
      </div>
    </div>
    ${views[currentView]?.() || renderDashboard()}
  `;
  bindCommon();
  bindView();
};

const bindCommon = () => {
  if (commonHandlersBound) return;
  commonHandlersBound = true;
  app.addEventListener("click", async (event) => {
    const editProductBtn = event.target.closest("[data-edit-product]");
    if (editProductBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 수정할 수 있습니다.");
        return;
      }
      const item = productById(editProductBtn.dataset.editProduct);
      if (!item) return;
      productFormDirty = false;
      document.getElementById("productFormTitle").textContent = "제품 수정";
      document.getElementById("productId").value = item.id;
      document.getElementById("productCategory").value = item.category;
      document.getElementById("productName").value = item.name;
      document.getElementById("productOrderCode").value = item.orderCode || "";
      document.getElementById("productStockUnit").value = item.stockUnit || "EA";
      document.getElementById("productStockUnit").readOnly = Boolean(item.stockUnit);
      document.getElementById("productOrderUnit").value = item.orderUnit || "EA";
      document.getElementById("productUnitsPerOrder").value = item.unitsPerOrder || 1;
      document.getElementById("productUnconfirmed").checked = item.stockConfirmed === false;
      document.getElementById("productCompany").innerHTML = productCompanyOptions(item.company || "", item.companyVendorId || "");
      document.getElementById("productCompany").value = productCompanySelectValue(item.company || "", item.companyVendorId || "");
      document.getElementById("productSubcategory").value = item.subcategory || "";
      document.getElementById("productStock").value = num(item.stock);
      document.getElementById("productOpeningStockToday").value = "";
      document.getElementById("productWarning").value = num(item.warningStock);
      document.getElementById("productLanding").value = num(item.landingQty);
      document.getElementById("productVendorManaged").checked = isVendorManagedProduct(item);
      document.getElementById("productRoomStocked").checked = Boolean(item.roomStocked);
      document.getElementById("productRoomPar").value = num(item.roomParQty) || 10;
      syncProductFields?.();
      document.getElementById("productForm")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    const deleteProductBtn = event.target.closest("[data-delete-product]");
    if (deleteProductBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 삭제할 수 있습니다.");
        return;
      }
      const id = deleteProductBtn.dataset.deleteProduct;
      const current = productById(id);
      const active = current?.active === false;
      if (!confirm(active ? "제품을 복원할까요?" : "제품을 선택 목록에서 삭제할까요? 입고·사용·실사 기록은 보존됩니다.")) return;
      const applyProductDelete = s => {
        const p = s.products.find(x => sameId(x.id, id));
        if (p) Object.assign(p, {active, ...auditUpdateFields(), updatedAt: new Date().toISOString()});
      };
      if (await saveState(active ? "제품 복원 완료" : "제품 삭제 완료", {apply: applyProductDelete})) render();
      return;
    }

    const moveProductOrderBtn = event.target.closest("[data-move-product-order]");
    if (moveProductOrderBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 순서를 변경할 수 있습니다.");
        return;
      }
      const [id, direction] = String(moveProductOrderBtn.dataset.moveProductOrder || "").split("::");
      const products = nonpayProductsInDisplayOrder();
      const index = products.findIndex((item) => sameId(item.id, id));
      const nextIndex = direction === "up" ? index - 1 : index + 1;
      if (index < 0 || nextIndex < 0 || nextIndex >= products.length) return;
      normalizeNonpaySortOrders();
      const current = products[index];
      const next = products[nextIndex];
      const currentOrder = current.sortOrder;
      current.sortOrder = next.sortOrder;
      next.sortOrder = currentOrder;
      productCategoryToKeepOpen = productCategory(current.category) || "비급여";
      render();
      await saveState("비급여 제품 순서 변경 완료", {
        savingMessage: "비급여 제품 순서 저장 중입니다...",
        doneMessage: "비급여 제품 순서 변경 완료"
      });
      return;
    }

    const editDoctorBtn = event.target.closest("[data-edit-doctor]");
    if (editDoctorBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 수정할 수 있습니다.");
        return;
      }
      const item = state.doctors.find((entry) => sameId(entry.id, editDoctorBtn.dataset.editDoctor));
      if (!item) return;
      document.getElementById("doctorFormTitle").textContent = "과 수정";
      document.getElementById("doctorId").value = item.id;
      document.getElementById("doctorOldName").value = item.name;
      document.getElementById("doctorDepartment").value = departmentCode(item.name);
      document.getElementById("doctorNewDepartment").value = "";
      document.getElementById("doctorNumber").value = item.name.replace(departmentCode(item.name), "");
      document.getElementById("doctorForm")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    const deleteDoctorBtn = event.target.closest("[data-delete-doctor]");
    if (deleteDoctorBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 삭제할 수 있습니다.");
        return;
      }
      const id = deleteDoctorBtn.dataset.deleteDoctor;
      const active = departmentById(id)?.active === false;
      if (!confirm(active ? "원장을 복원할까요?" : "원장을 선택 목록에서 삭제할까요? 수술과 과거 기록은 보존됩니다.")) return;
      if (await saveState("원장 목록 변경 완료", {apply: s => {
        const d = s.doctors.find(x => sameId(x.id,id));
        if (d) Object.assign(d,{active, ...auditUpdateFields(), updatedAt:new Date().toISOString()});
      }})) render();
      return;
    }

    const editSurgeryBtn = event.target.closest("[data-edit-surgery]");
    if (editSurgeryBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 수정할 수 있습니다.");
        return;
      }
      const item = surgeryById(editSurgeryBtn.dataset.editSurgery);
      if (!item) return;
      document.getElementById("surgeryFormTitle").textContent = "수술 수정";
      document.getElementById("surgeryId").value = item.id;
      document.getElementById("surgeryDepartment").value = item.department || inferSurgeryDepartment(item.name);
      document.getElementById("surgeryName").value = item.name;
      app.querySelectorAll("[data-surgery-doctor]").forEach((input) => {
        input.checked = surgeryDoctorIds(item).some((id) => sameId(id, input.value));
      });
      syncSurgeryDoctorScope?.();
      document.getElementById("surgeryForm")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    const deleteSurgeryBtn = event.target.closest("[data-delete-surgery]");
    if (deleteSurgeryBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 삭제할 수 있습니다.");
        return;
      }
      const id = deleteSurgeryBtn.dataset.deleteSurgery;
      const active = surgeryById(id)?.active === false;
      if (!confirm(active ? "수술을 복원할까요?" : "수술을 선택 목록에서 삭제할까요? 과거 기록은 보존됩니다.")) return;
      if (await saveState("수술 목록 변경 완료", {apply: s => {
        const surgery = s.surgeries.find(x => sameId(x.id,id));
        if (surgery) Object.assign(surgery,{active, ...auditUpdateFields(), updatedAt:new Date().toISOString()});
      }})) render();
      return;
    }

    const editRuleBtn = event.target.closest("[data-edit-rule]");
    if (editRuleBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 수정할 수 있습니다.");
        return;
      }
      const rule = usageRuleById(editRuleBtn.dataset.editRule);
      if (!rule) return;
      document.getElementById("usageRuleFormTitle").textContent = "수술별 사용관리 수정";
      document.getElementById("usageRuleId").value = rule.id;
      document.getElementById("ruleDepartment").value = rule.department || departmentCode(departmentById(rule.doctorId)?.name || "") || document.getElementById("ruleDepartment").value;
      filterRuleOptions?.("department");
      document.getElementById("ruleDoctor").value = rule.doctorId;
      filterRuleOptions?.("doctor");
      document.getElementById("ruleSurgery").value = rule.surgeryId;
      const items = ruleItems(rule);
      app.querySelectorAll("[data-rule-product]").forEach((input) => {
        const item = items.find((entry) => sameId(entry.productId, input.value));
        input.checked = Boolean(item);
        const qtyInput = app.querySelector(`[data-rule-product-qty="${input.value}"]`);
        if (qtyInput) qtyInput.value = item ? Math.max(1, num(item.qty)) : 1;
      });
      document.getElementById("usageRuleForm")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    const deleteRuleBtn = event.target.closest("[data-delete-rule]");
    if (deleteRuleBtn) {
      if (!canManageSettings()) {
        alert("관리자와 책임사용자만 삭제할 수 있습니다.");
        return;
      }
      if (!confirm("수술별 사용관리 규칙을 삭제할까요?")) return;
      const ruleId = deleteRuleBtn.dataset.deleteRule;
      const applyRuleDelete = (s) => {
        s.usageRules = s.usageRules.filter((item) => !sameId(item.id, ruleId));
      };
      applyRuleDelete(state);
      render();
      await saveState("수술별 사용관리 삭제 완료", { apply: applyRuleDelete });
      return;
    }
  });
};

const bindView = () => {
  const handlers = {
    dashboard: bindDashboard,
    purchase: bindPurchaseOrders,
    receipts: bindReceipts,
    use: bindUse,
    morningcount: bindMorningCount,
    history: () => { bindHistory(); if (canManageSettings()) bindRoomCloseHistory(); },
    edit: bindEditUsage,
    settings: bindSettings
  };
  handlers[currentView]?.();
};

const prescriptionSettingsGroupOptions = (selected = "") => PRESCRIPTION_MATERIAL_GROUPS
  .map((group) => `<option value="${escapeHtml(group)}" ${group === selected ? "selected" : ""}>${escapeHtml(group)}</option>`)
  .join("");

const renderPrescriptionSettings = () => {
  const materials = effectivePrescriptionMaterials({ includeInactive: true });
  const activeCount = materials.filter((item) => item.active).length;
  const customCount = materials.filter((item) => item.custom).length;
  const grouped = new Map(PRESCRIPTION_MATERIAL_GROUPS.map((group) => [group, []]));
  materials.forEach((material) => grouped.get(material.managedGroup)?.push(material));
  const groupHtml = PRESCRIPTION_MATERIAL_GROUPS.map((group) => {
    const rows = grouped.get(group) || [];
    return `<details class="item prescription-admin-group" data-prescription-admin-group="${escapeHtml(group)}" open>
      <summary><span>${escapeHtml(group)}</span><span class="pill">${rows.length}항목</span></summary>
      <div class="prescription-admin-dropzone" data-prescription-drop-group="${escapeHtml(group)}">
        ${rows.map((material) => `<div class="prescription-admin-row ${material.active ? "" : "inactive"}" data-prescription-setting-row="${escapeHtml(material.settingsId)}" data-prescription-search="${escapeHtml(normalizedPrescriptionCatalogName(`${material.code || ''} ${material.name} ${material.managedFamily}`))}">
          <span class="prescription-drag-handle" draggable="true" data-prescription-drag-handle="${escapeHtml(material.settingsId)}" title="마우스로 끌어서 순서 이동" aria-label="${escapeHtml(material.name)} 순서 이동">⋮⋮</span>
          <span class="prescription-admin-name" title="${escapeHtml(material.name)}"><strong>${escapeHtml(material.name)}</strong><small>${escapeHtml(material.code || "코드 미등록")} · ${material.custom ? "추가 제품" : "처방종류 원본"}</small></span>
          <label class="prescription-stock-link">재고 연결<select data-prescription-stock-link="${escapeHtml(material.settingsId)}"><option value="">정확히 같은 이름만 연결</option><option value="__excluded__" ${material.inventoryMode === 'excluded' ? 'selected' : ''}>재고 제외 (행위료·확인 항목)</option>${state.products.map(p => `<option value="${escapeHtml(p.id)}" ${material.linkedProductId === p.id ? 'selected' : ''}>${escapeHtml(p.orderCode || '')} ${escapeHtml(p.name)} / ${escapeHtml(p.stockUnit || '개')}</option>`).join('')}</select></label>
          <select data-prescription-setting-group="${escapeHtml(material.settingsId)}" aria-label="${escapeHtml(material.name)} 묶음">${prescriptionSettingsGroupOptions(material.managedGroup)}</select>
          <input type="text" value="${escapeHtml(material.managedFamily)}" data-prescription-setting-family="${escapeHtml(material.settingsId)}" placeholder="같은 제품 규격 묶음" aria-label="${escapeHtml(material.name)} 하위 묶음">
          <button type="button" class="secondary" data-edit-prescription-material="${escapeHtml(material.settingsId)}">코드·명칭 수정</button><button class="secondary prescription-active-toggle" type="button" data-toggle-prescription-setting="${escapeHtml(material.settingsId)}">${material.active ? "목록에서 삭제" : "복원"}</button>
        </div>`).join("") || `<div class="prescription-admin-empty" data-prescription-group-empty>이 묶음에는 제품이 없습니다. 다른 묶음의 제품을 끌어 놓을 수 있습니다.</div>`}
      </div>
    </details>`;
  }).join("");
  return `<section class="prescription-settings-layout">
    <form class="card prescription-add-form" id="prescriptionSettingForm">
      <div class="item-title"><span>처방 제품 추가·수정</span><span class="pill">코드 + 제품명</span></div>
      <p class="helper">제품명·처방코드를 수동으로 관리합니다. 구매코드는 제품관리에서 별도로 관리합니다. 삭제 시 과거 기록은 남습니다.</p>
      <input id="prescriptionSettingId" type="hidden"><label>처방코드 (선택)<input id="prescriptionSettingCode" maxlength="80" autocomplete="off"></label><label for="prescriptionSettingName">제품 명칭</label>
      <input id="prescriptionSettingName" required autocomplete="off" placeholder="처방전에 표시할 정식 명칭">
      <div class="prescription-add-fields">
        <label>큰 묶음<select id="prescriptionSettingGroup" required>${prescriptionSettingsGroupOptions("일반재료")}</select></label>
        <label>같은 제품 규격 묶음<input id="prescriptionSettingFamily" placeholder="예: VICRYL PLUS (선택)"></label>
      </div>
      <details><summary>구매코드·재고 연결 함께 설정</summary>
        <label>실제 재고 제품<select id="materialInventoryProduct"><option value="__auto__">기존 연결 유지 / 정확한 이름 연결</option><option value="__excluded__">행위료 등 재고 제외</option><option value="__new__">새 재고 제품 등록 (기존 제품이 없을 때만)</option>${state.products.filter(p=>p.active!==false).map(p=>`<option value="${escapeHtml(p.id)}">${escapeHtml(p.orderCode||'')} · ${escapeHtml(p.name)}</option>`).join('')}</select></label>
        <div id="materialInventoryFields" hidden><label>실제 재고 제품명<input id="materialInventoryName"></label><label>구매팀 품목코드<input id="materialPurchaseCode"></label><p id="materialCodeCheck" class="helper" role="status"></p>
        <div class="row three"><label>사용 단위<input id="materialStockUnit" value="EA"></label><label>구매 단위<input id="materialOrderUnit" value="EA"></label><label>구매 1단위당 수량<input id="materialFactor" type="number" min="1" step="1" value="1"></label></div><p id="materialUnitPreview" class="helper"></p>
        <p class="helper">기존 비급여는 기존 제품을 연결하세요. 새 재고 제품은 미확정으로 시작합니다. 재고·입고 이력은 유지됩니다.</p></div>
      </details>
      <button type="submit">재료·코드 함께 저장</button><button class="secondary" type="button" id="prescriptionSettingReset">새로 입력</button>
    </form>
    <div class="card prescription-admin-card">
      <div class="prescription-admin-head">
        <div><h2>처방 목록 관리</h2><p class="helper">⋮⋮를 끌어 순서를 바꾸거나 다른 큰 묶음으로 옮길 수 있습니다.</p></div>
        <div class="prescription-admin-count"><strong>${activeCount}</strong>사용 중 · <strong>${customCount}</strong>추가</div>
      </div>
      <div class="prescription-admin-tools">
        <input id="prescriptionSettingSearch" type="search" placeholder="처방코드·제품명·규격 검색" aria-label="처방 제품 찾기">
        <select id="prescriptionSettingGroupFilter" aria-label="큰 묶음 필터"><option value="">전체 묶음</option>${prescriptionSettingsGroupOptions()}</select>
      </div>
      <div class="prescription-admin-column-head"><span></span><span>제품 명칭</span><span>큰 묶음</span><span>같은 제품 규격 묶음</span><span>표시</span></div>
      <div class="prescription-admin-groups">${groupHtml}</div>
    </div>
  </section>`;
};

const prescriptionSettingChange = (material, patch = {}) => ({
  id: material.settingsId,
  name: material.name,
  custom: material.custom === true,
  ...(material.custom ? { section: material.section || prescriptionSectionForGroup(material.managedGroup) } : {}),
  ...patch,
  ...auditUpdateFields(),
  updatedAt: new Date().toISOString()
});

const savePrescriptionSettingChanges = async (changes, message, applyInventory = null) => {
  if (!changes.length) return;
  const applyChanges = (targetState) => { if(applyInventory) applyInventory(targetState); applyPrescriptionSettingChanges(targetState, changes); };
  if (await saveState(message, { apply: applyChanges })) {
    prescriptionSettingsDirty = false;
    render();
  }
};

const bindPrescriptionSettings = () => {
  document.querySelectorAll('[data-prescription-stock-link]').forEach(select => select.addEventListener('change', async () => {
    if (!canManageSettings()) return;
    const material = effectivePrescriptionMaterials({includeInactive:true}).find(m => m.settingsId === select.dataset.prescriptionStockLink);
    if (!material) return;
    await savePrescriptionSettingChanges([prescriptionSettingChange(material, {linkedProductId: select.value === '__excluded__' ? '' : select.value, inventoryMode: select.value === '__excluded__' ? 'excluded' : ''})], '처방 재고 연결 저장 완료');
  }));
  const form = document.getElementById("prescriptionSettingForm");
  document.getElementById("prescriptionSettingReset")?.addEventListener("click", () => {
    if (prescriptionSettingsDirty && !confirm("저장하지 않은 내용을 비울까요?")) return;
    form.reset(); document.getElementById("prescriptionSettingId").value = ""; syncMaterialInventory(); prescriptionSettingsDirty = false;
  });
  document.querySelectorAll("[data-edit-prescription-material]").forEach(b => b.addEventListener("click", () => {
    if (prescriptionSettingsDirty && !confirm("저장하지 않은 내용을 비우고 수정할까요?")) return;
    const m = effectivePrescriptionMaterials({includeInactive:true}).find(x => x.settingsId === b.dataset.editPrescriptionMaterial);
    if (!m) return;
    document.getElementById("prescriptionSettingId").value = m.settingsId;
    document.getElementById("prescriptionSettingName").value = m.name;
    document.getElementById("prescriptionSettingCode").value = m.code || "";
    document.getElementById("prescriptionSettingGroup").value = m.managedGroup;
    document.getElementById("prescriptionSettingFamily").value = m.managedFamily;
    document.getElementById("materialInventoryProduct").value = m.inventoryMode === 'excluded' ? '__excluded__' : m.linkedProductId || '__auto__';
    syncMaterialInventory();
    prescriptionSettingsDirty = false; form.scrollIntoView({block:"start",behavior:"smooth"});
  }));
  const syncMaterialInventory = () => {
    const choice = document.getElementById("materialInventoryProduct").value;
    const p = productById(choice);
    document.getElementById("materialInventoryFields").hidden = !p && choice !== '__new__';
    document.getElementById("materialInventoryName").value = p?.name || document.getElementById("prescriptionSettingName").value;
    document.getElementById("materialPurchaseCode").value = p?.orderCode || '';
    document.getElementById("materialStockUnit").value = p?.stockUnit || 'EA';
    document.getElementById("materialStockUnit").readOnly = Boolean(p?.stockUnit);
    document.getElementById("materialOrderUnit").value = p?.orderUnit || 'EA';
    document.getElementById("materialFactor").value = p?.unitsPerOrder || 1;
    previewMaterialUnit();
  };
  const previewMaterialUnit = () => {
    const factor = Number(document.getElementById("materialFactor").value);
    document.getElementById("materialUnitPreview").textContent = factor > 0 ? `1 ${document.getElementById("materialOrderUnit").value} = ${factor} ${document.getElementById("materialStockUnit").value}` : '단위를 확인해 주세요.';
    const code=document.getElementById('materialPurchaseCode').value.trim().toUpperCase();
    const reference=(window.ORPurchaseCatalog||[]).find(x=>String(x.code).toUpperCase()===code);
    document.getElementById('materialCodeCheck').textContent=!code?'구매팀에서 사용하는 코드를 입력하세요.':reference?`제공 물류목록: ${reference.name} · ${reference.spec} · ${reference.orderUnit}. 선택 제품과 같은지 확인하세요.`:'제공 물류목록에서 찾지 못한 코드입니다. 새 품목이라면 구매팀에 확인한 코드만 입력하세요.';
  };
  document.getElementById("materialInventoryProduct").addEventListener('change',syncMaterialInventory);
  ['materialFactor','materialOrderUnit','materialStockUnit','materialPurchaseCode'].forEach(id=>document.getElementById(id).addEventListener('input',previewMaterialUnit));
  const search = document.getElementById("prescriptionSettingSearch");
  const groupFilter = document.getElementById("prescriptionSettingGroupFilter");
  const materialById = () => new Map(effectivePrescriptionMaterials({ includeInactive: true }).map((item) => [String(item.settingsId), item]));
  const filterRows = () => {
    const needle = normalizedPrescriptionCatalogName(search?.value);
    const selectedGroup = groupFilter?.value || "";
    document.querySelectorAll("[data-prescription-admin-group]").forEach((groupElement) => {
      const group = groupElement.dataset.prescriptionAdminGroup || "";
      let visibleCount = 0;
      groupElement.querySelectorAll("[data-prescription-setting-row]").forEach((row) => {
        const visible = (!selectedGroup || selectedGroup === group) && (!needle || String(row.dataset.prescriptionSearch || "").includes(needle));
        row.hidden = !visible;
        if (visible) visibleCount += 1;
      });
      groupElement.hidden = Boolean(selectedGroup && selectedGroup !== group) || (Boolean(needle) && visibleCount === 0);
      if (visibleCount && (needle || selectedGroup)) groupElement.open = true;
    });
  };
  [search, groupFilter].forEach((input) => input?.addEventListener("input", filterRows));
  form?.querySelectorAll("input, select").forEach((input) => input.addEventListener("input", () => { prescriptionSettingsDirty = true; }));
  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const name = document.getElementById("prescriptionSettingName")?.value?.trim() || "";
    const group = document.getElementById("prescriptionSettingGroup")?.value || "일반재료";
    const family = document.getElementById("prescriptionSettingFamily")?.value?.trim() || "";
    if (!name) return;
    const editingId = document.getElementById("prescriptionSettingId").value;
    const code = document.getElementById("prescriptionSettingCode").value.trim();
    const existing = materialById().get(editingId);
    const duplicate = effectivePrescriptionMaterials({ includeInactive: true }).filter(item => item.settingsId !== editingId)
      .find((item) => normalizedPrescriptionCatalogName(item.name) === normalizedPrescriptionCatalogName(name));
    if (duplicate) {
      alert(`이미 등록된 제품입니다: ${duplicate.name}`);
      document.getElementById("prescriptionSettingName")?.focus();
      return;
    }
    const choice = document.getElementById("materialInventoryProduct").value;
    const inventoryPatch = choice === '__excluded__' ? {inventoryMode:'excluded',linkedProductId:''} : {};
    let applyInventory = null;
    if (!choice.startsWith('__') || choice === '__new__') {
      const productId = choice === '__new__' ? uid() : choice;
      const productName = document.getElementById("materialInventoryName").value.trim() || name;
      const orderCode = document.getElementById("materialPurchaseCode").value.trim();
      const stockUnit = document.getElementById("materialStockUnit").value.trim(), orderUnit = document.getElementById("materialOrderUnit").value.trim(), unitsPerOrder = Number(document.getElementById("materialFactor").value);
      if (!stockUnit || !orderUnit || !Number.isSafeInteger(unitsPerOrder) || unitsPerOrder < 1) return alert('단위와 포장당 수량을 확인해 주세요.');
      if(choice === '__new__' && (!orderCode || !confirm('기존 제품이 없는지 확인하셨습니까? 새 구매재료를 등록합니다.'))) return;
      Object.assign(inventoryPatch,{inventoryMode:'',linkedProductId:productId});
      applyInventory = target => {
        if(orderCode && target.products.some(p=>p.id!==productId&&String(p.orderCode||'').toLowerCase()===orderCode.toLowerCase()))throw new Error('이미 다른 제품에 등록된 구매코드입니다.');
        let p=target.products.find(p=>p.id===productId);
        if(!p && choice!=='__new__')throw new Error('재고 제품을 찾을 수 없습니다.');
        if(p?.active===false)throw new Error('삭제된 제품입니다. 먼저 복원해 주세요.');
        if(p?.stockUnit&&p.stockUnit!==stockUnit)throw new Error('기록 중인 사용 단위는 변경할 수 없습니다.');
        if(!p){p={id:productId,category:'PURCHASE',stock:0,baseStock:0,stockConfirmed:false,warningStock:0};target.products.push(p);}
        Object.assign(p,{name:productName,orderCode,purchaseName:productName,stockUnit,orderUnit,unitsPerOrder,...auditUpdateFields(),updatedAt:new Date().toISOString()});
      };
    }
    if (existing) {
      await savePrescriptionSettingChanges([prescriptionSettingChange(existing, { name, code, group, family, ...inventoryPatch, aliases: [...new Set([existing.name, ...(existing.aliases || [])])] })], "처방 제품 수정 완료", applyInventory);
      return;
    }
    const groupItems = effectivePrescriptionMaterials({ includeInactive: true }).filter((item) => item.managedGroup === group);
    const maxOrder = groupItems.reduce((max, item) => Math.max(max, prescriptionMaterialSortValue(item)), 0);
    const id = `prescription-custom:${uid()}`;
    await savePrescriptionSettingChanges([{
      id, name, code, custom: true, active: true, group, family, ...inventoryPatch,
      section: prescriptionSectionForGroup(group), sortOrder: maxOrder + 10,
      ...auditCreateFields(), ...auditUpdateFields(),
      createdAt: new Date().toISOString(), updatedAt: new Date().toISOString()
    }], "처방 제품 추가 완료", applyInventory);
  });
  document.querySelectorAll("[data-prescription-setting-group]").forEach((select) => {
    select.addEventListener("change", async () => {
      const material = materialById().get(String(select.dataset.prescriptionSettingGroup));
      const group = select.value;
      if (!material || group === material.managedGroup) return;
      const targetItems = effectivePrescriptionMaterials({ includeInactive: true }).filter((item) => item.managedGroup === group);
      const maxOrder = targetItems.reduce((max, item) => Math.max(max, prescriptionMaterialSortValue(item)), 0);
      await savePrescriptionSettingChanges([prescriptionSettingChange(material, {
        group, sortOrder: maxOrder + 10,
        ...(material.custom ? { section: prescriptionSectionForGroup(group) } : {})
      })], "처방 묶음 변경 완료");
    });
  });
  document.querySelectorAll("[data-prescription-setting-family]").forEach((input) => {
    input.addEventListener("change", async () => {
      const material = materialById().get(String(input.dataset.prescriptionSettingFamily));
      if (!material) return;
      const family = input.value.trim();
      if (family === material.managedFamily) return;
      await savePrescriptionSettingChanges([prescriptionSettingChange(material, { family })], "규격 묶음 변경 완료");
    });
  });
  document.querySelectorAll("[data-toggle-prescription-setting]").forEach((button) => {
    button.addEventListener("click", async () => {
      const material = materialById().get(String(button.dataset.togglePrescriptionSetting));
      if (!material) return;
      if (material.active && !confirm('이 재료를 앞으로의 처방 목록에서 삭제할까요? 과거 케이스 기록은 보존됩니다.')) return;
      await savePrescriptionSettingChanges([prescriptionSettingChange(material, { active: !material.active })], material.active ? "처방 제품 숨김 완료" : "처방 제품 다시 사용");
    });
  });

  let draggedId = "";
  let dropTargetRow = null;
  let dropAfter = false;
  const clearDragState = () => {
    document.querySelectorAll(".prescription-admin-row.dragging, .prescription-admin-row.drop-before, .prescription-admin-row.drop-after, .prescription-admin-dropzone.drag-over")
      .forEach((element) => element.classList.remove("dragging", "drop-before", "drop-after", "drag-over"));
    draggedId = "";
    dropTargetRow = null;
    dropAfter = false;
  };
  const moveDraggedMaterial = async (targetGroup, targetId = "", after = false) => {
    const materials = effectivePrescriptionMaterials({ includeInactive: true });
    const dragged = materials.find((item) => String(item.settingsId) === String(draggedId));
    if (!dragged || !PRESCRIPTION_MATERIAL_GROUPS.includes(targetGroup)) return;
    const targetRows = materials.filter((item) => item.managedGroup === targetGroup && String(item.settingsId) !== String(draggedId));
    let insertIndex = targetRows.length;
    if (targetId) {
      const found = targetRows.findIndex((item) => String(item.settingsId) === String(targetId));
      if (found >= 0) insertIndex = found + (after ? 1 : 0);
    }
    targetRows.splice(insertIndex, 0, dragged);
    const previous = targetRows[insertIndex - 1];
    const next = targetRows[insertIndex + 1];
    const previousOrder = previous ? prescriptionMaterialSortValue(previous) : null;
    const nextOrder = next ? prescriptionMaterialSortValue(next) : null;
    let sortOrder = previousOrder === null ? (nextOrder === null ? 10 : nextOrder - 10) : (nextOrder === null ? previousOrder + 10 : (previousOrder + nextOrder) / 2);
    let changes;
    if (!Number.isFinite(sortOrder) || (previousOrder !== null && nextOrder !== null && Math.abs(nextOrder - previousOrder) < 0.001)) {
      changes = targetRows.map((item, index) => prescriptionSettingChange(item, {
        group: targetGroup, sortOrder: (index + 1) * 10,
        ...(item.custom ? { section: prescriptionSectionForGroup(targetGroup) } : {})
      }));
    } else {
      changes = [prescriptionSettingChange(dragged, {
        group: targetGroup, sortOrder,
        ...(dragged.custom ? { section: prescriptionSectionForGroup(targetGroup) } : {})
      })];
    }
    await savePrescriptionSettingChanges(changes, "처방 제품 순서 변경 완료");
  };
  document.querySelectorAll("[data-prescription-drag-handle]").forEach((handle) => {
    handle.addEventListener("dragstart", (event) => {
      draggedId = handle.dataset.prescriptionDragHandle || "";
      event.dataTransfer.effectAllowed = "move";
      event.dataTransfer.setData("text/plain", draggedId);
      handle.closest(".prescription-admin-row")?.classList.add("dragging");
    });
    handle.addEventListener("dragend", clearDragState);
  });
  document.querySelectorAll("[data-prescription-setting-row]").forEach((row) => {
    row.addEventListener("dragover", (event) => {
      if (!draggedId || String(row.dataset.prescriptionSettingRow) === String(draggedId)) return;
      event.preventDefault();
      event.stopPropagation();
      const rect = row.getBoundingClientRect();
      dropAfter = event.clientY > rect.top + rect.height / 2;
      dropTargetRow?.classList.remove("drop-before", "drop-after");
      dropTargetRow = row;
      row.classList.add(dropAfter ? "drop-after" : "drop-before");
    });
    row.addEventListener("drop", async (event) => {
      if (!draggedId) return;
      event.preventDefault();
      event.stopPropagation();
      const targetGroup = row.closest("[data-prescription-drop-group]")?.dataset.prescriptionDropGroup || "";
      const targetId = row.dataset.prescriptionSettingRow || "";
      const after = dropAfter;
      await moveDraggedMaterial(targetGroup, targetId, after);
      clearDragState();
    });
  });
  document.querySelectorAll("[data-prescription-drop-group]").forEach((zone) => {
    zone.addEventListener("dragover", (event) => {
      if (!draggedId || event.target.closest("[data-prescription-setting-row]")) return;
      event.preventDefault();
      zone.classList.add("drag-over");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
    zone.addEventListener("drop", async (event) => {
      if (!draggedId || event.target.closest("[data-prescription-setting-row]")) return;
      event.preventDefault();
      await moveDraggedMaterial(zone.dataset.prescriptionDropGroup || "");
      clearDragState();
    });
  });
};

const effectivePrescriptionPatterns = () => window.ORPrescriptionAdmin.effective(window.ORPrescriptionPatterns?.patterns, state.prescriptionPatternSettings);
let prescriptionAdminModule = null;
const getPrescriptionAdminModule = () => prescriptionAdminModule || (prescriptionAdminModule = window.createPrescriptionAdminModule({
  getState: () => state, materials: () => effectivePrescriptionMaterials(), escapeHtml, uid,
  saveState, render, canManageSettings, auditUpdateFields
}));
let settingsModule = null;
let storageAdminModule = null;
const getStorageAdminModule = () => storageAdminModule || (storageAdminModule = window.createStorageAdminModule({
  escapeHtml, today, actor:currentAuditUser, state:()=>state, store:()=>storageV2, separated:()=>!!storageMeta, render,
  backfillReconcile:next=>{const previous=state;try{state=next;reconcileProductStocks();}finally{state=previous;}},
  stockUnconfirmed:isUnconfirmedStock,
  backfillLedgers:async()=>{const snapshot=await storageSdk.getDocsFromServer(collection(db,'implantRecords'));return snapshot.docs.map(d=>({...d.data(),id:d.id}));},
  backfillVerify:(plan,next,records)=>{
    for(const change of plan.changes.filter(c=>c.additions.some(a=>a.ledger))){
      const usage=next.usages.find(u=>u.id===change.usageId),matches=records.filter(r=>r.usageId===usage.id);
      if(matches.length!==1||!matches[0].ocsManaged||matches[0].ocsRevision!==usage.ocsRevision)throw Error('업체 장부 재조회 확인이 필요합니다. 다시 반영하지 말고 장부를 확인해 주세요.');
      const expected={},actual={};
      for(const id of usage.productIds)if(window.OROcsLedger.needsLedger(next.products.find(p=>p.id===id)))expected[id]=(expected[id]||0)+1;
      for(const i of matches[0].implants||[])for(const item of i.ocsItems||[])actual[item.productId]=(actual[item.productId]||0)+item.qty;
      if(!window.ORStorageV2.equal(expected,actual))throw Error('장부 수량 재조회가 일치하지 않습니다.');
    }
  },
  backfillLedgerWrites:(plan,records,at)=>async(tx,remote,next)=>{
    const writers=[];
    for(const change of plan.changes.filter(c=>c.additions.some(a=>a.ledger)))writers.push(await prepareOcsLedgerWrites({id:change.usageId,at},records)(tx,remote,next));
    return ()=>writers.forEach(write=>write());
  },
  lock:busy=>{savingCount=Math.max(0,savingCount+(busy?1:-1));saving=savingCount>0;},
  accept:loaded=>{storageMeta=loaded.meta;state=normalizeState(loaded.state);durableState=window.ORStorageV2.clone(state);}
}));
const getSettingsModule = () => {
  if (!window.createSettingsModule) throw new Error("설정 모듈을 불러오지 못했습니다.");
  if (!settingsModule) {
    settingsModule = window.createSettingsModule({
      getApp: () => app,
      getCurrentSettingsView: () => currentSettingsView,
      isSaving: () => saving,
      setCurrentSettingsView: (view) => { currentSettingsView = view; },
      settingsMenus,
      canManageSettings,
      render,
      renderProducts,
      renderPrescriptionSettings,
      renderPrescriptionPatterns: () => getPrescriptionAdminModule().render(),
      bindPrescriptionPatterns: () => getPrescriptionAdminModule().bind(),
      renderStorage: () => getStorageAdminModule().render(),
      bindStorage: () => getStorageAdminModule().bind(),
      hasUnsavedSettings: () => storageAdminModule?.isDirty() || isProductFormProtected() || isPrescriptionSettingsProtected(),
      renderDoctors,
      renderSurgeries,
      renderUsageRules,
      renderImplantVendors,
      renderBackup,
      bindProducts,
      bindPrescriptionSettings,
      bindDoctors,
      bindSurgeries,
      bindUsageRules,
      bindImplantVendors,
      bindBackup
    });
  }
  return settingsModule;
};

const renderSettings = () => getSettingsModule().renderSettings();
const bindSettings = () => getSettingsModule().bindSettings();

let dashboardModule = null;
const getDashboardModule = () => {
  if (!window.createDashboardModule) throw new Error("대시보드 모듈을 불러오지 못했습니다.");
  if (!dashboardModule) {
    dashboardModule = window.createDashboardModule({
      getState: () => state,
      getApp: () => app,
      setCurrentView: (view) => { currentView = view; },
      render,
      saveState,
      num,
      alphaFirstCompare,
      today,
      productCategory,
      productCategoryLabel,
      productById,
      isVendorManagedProduct,
      receiptDateValue,
      receiptStockDelta,
      landingUsageLines,
      pendingUsagesOpen,
      PRODUCT_CATEGORIES,
      CASE_ROOM_COUNT,
      escapeHtml,
      usageItem,
      lowProductItem
    });
  }
  return dashboardModule;
};

const renderDashboard = () => getDashboardModule().renderDashboard();
const bindDashboard = () => getDashboardModule().bindDashboard();

const productItem = (item, options = {}) => {
  const vendorManaged = isVendorManagedProduct(item);
  const low = !vendorManaged && !isUnconfirmedStock(item) && num(item.stock) <= num(item.warningStock);
  const detail = [
    `분류: ${escapeHtml(productCategoryLabel(item.category))}`,
    item.orderCode ? `코드: ${escapeHtml(item.orderCode)}` : "",
    item.medicationCode ? `약품·처방코드: ${escapeHtml(item.medicationCode)} · 청구코드: ${escapeHtml(item.billingCode || item.medicationCode)}` : "",
    item.company ? `업체: ${escapeHtml(item.company)}` : "",
    item.subcategory ? `세부: ${escapeHtml(item.subcategory)}` : "",
    vendorManaged ? "업체관리 · 재고차감 제외" : "",
    item.roomStocked ? `방 배치 · 기본 ${num(item.roomParQty) || 10}개/방` : ""
  ].filter(Boolean).join(" · ");
  return `
    <div class="item">
      <div class="item-title">
        <span>${escapeHtml(item.name)}</span>
        <span class="pill ${low ? "low" : ""}">${low ? "경고" : item.category}</span>
      </div>
      <div class="meta">
        <span>${detail}</span>
        <span>${isUnconfirmedStock(item) ? "재고 미확정 · 사용량 기록 중" : vendorManaged ? "업체관리품 · 업체 장부 기록" : `${item.roomStocked ? "총재고(보관실+방 합계)" : "현재고"}: ${num(item.stock)} · 경고수량: ${num(item.warningStock)}${item.category === "비급여" ? "" : ` · 랜딩수량: ${num(item.landingQty)}`}`}</span>
      </div>
      ${canManageSettings() ? `<div class="actions">
        ${options.showSort ? `
          <button class="secondary" type="button" data-move-product-order="${item.id}::up" ${options.canMoveUp ? "" : "disabled"}>위</button>
          <button class="secondary" type="button" data-move-product-order="${item.id}::down" ${options.canMoveDown ? "" : "disabled"}>아래</button>
        ` : ""}
        <button class="secondary" type="button" data-edit-product="${item.id}">수정</button>
        <button class="danger" type="button" data-delete-product="${item.id}">${item.active === false ? "복원 (삭제됨)" : "삭제"}</button>
      </div>` : ""}
    </div>
  `;
};

const lowProductItem = (item, hidden = false) => {
  const shortage = Math.max(0, num(item.warningStock) - num(item.stock));
  const reason = num(item.stock) <= num(item.warningStock)
    ? `${item.roomStocked ? "총재고(보관실+방 합계)" : "현재고"} ${num(item.stock)}개가 경고수량 ${num(item.warningStock)}개 이하입니다.${shortage ? ` ${shortage}개 더 있어야 경고에서 벗어납니다.` : ""}`
    : "";
  return `
    <div class="item">
      <div class="item-title">
        <span>${escapeHtml(item.name)}</span>
        <span class="pill low">경고</span>
      </div>
      <div class="meta">
        <span>분류: ${escapeHtml(productCategoryLabel(item.category))}${item.company ? ` · 업체: ${escapeHtml(item.company)}` : ""}${item.subcategory ? ` · 세부: ${escapeHtml(item.subcategory)}` : ""}</span>
        <span>${item.roomStocked ? "총재고(보관실+방 합계)" : "현재고"}: ${num(item.stock)} · 경고수량: ${num(item.warningStock)}${item.category === "비급여" ? "" : ` · 랜딩수량: ${num(item.landingQty)}`}</span>
        <span>${escapeHtml(reason)}</span>
      </div>
      <div class="actions">
        <button class="secondary" type="button" data-${hidden ? "show" : "hide"}-low-product="${item.id}">${hidden ? "다시 보이기" : "감추기"}</button>
      </div>
    </div>
  `;
};

const renderGroupedProducts = (withActions) => {
  if (!state.products.length) return `<div class="empty">제품을 추가해 주세요.</div>`;
  const categories = PRODUCT_CATEGORIES;
  return categories.map((category) => {
    const categoryItems = state.products.filter((item) => (withActions || item.active !== false) && productCategory(item.category) === category).sort(productDisplaySort(category));
    if (!categoryItems.length) return "";
    if (category === "비급여") {
      return `
        <details class="item" ${withActions && productCategoryToKeepOpen === category ? "open" : ""}>
          <summary><span>비급여</span><span class="pill">${categoryItems.length}</span></summary>
          <div class="details-body">
            ${categoryItems.map((item, index) => withActions
              ? productItem(item, { showSort: true, canMoveUp: index > 0, canMoveDown: index < categoryItems.length - 1 })
              : productCheckItem(item)).join("")}
          </div>
        </details>
      `;
    }
    const companies = [...new Set(categoryItems.map((item) => item.company || "업체 없음"))].sort(alphaFirstCompare);
    return `
      <details class="item">
        <summary><span>${escapeHtml(productCategoryLabel(category))}</span><span class="pill">${categoryItems.length}</span></summary>
        <div class="details-body">
          ${companies.map((company) => renderProductCompanyGroup(categoryItems, company, category, withActions)).join("")}
        </div>
      </details>
    `;
  }).join("");
};

const renderProductCompanyGroup = (items, company, category, withActions) => {
  const companyItems = items.filter((item) => (item.company || "업체 없음") === company).sort(byName);
  if (category !== "ANCHOR") {
    return `
      <details class="item">
        <summary><span>${escapeHtml(company)}</span><span class="pill">${companyItems.length}</span></summary>
        <div class="details-body">
          ${companyItems.map((item) => withActions ? productItem(item) : productCheckItem(item)).join("")}
        </div>
      </details>
    `;
  }
  const subcategories = [...new Set(companyItems.map((item) => item.subcategory || "분류 없음"))].sort(alphaFirstCompare);
  return `
    <details class="item">
      <summary><span>${escapeHtml(company)}</span><span class="pill">${companyItems.length}</span></summary>
      <div class="details-body">
        ${subcategories.map((subcategory) => {
          const subItems = companyItems.filter((item) => (item.subcategory || "분류 없음") === subcategory).sort(byName);
          return `
            <details class="item">
              <summary><span>${escapeHtml(subcategory)}</span><span class="pill">${subItems.length}</span></summary>
              <div class="details-body">
                ${subItems.map((item) => withActions ? productItem(item) : productCheckItem(item)).join("")}
              </div>
            </details>
          `;
        }).join("")}
      </div>
    </details>
  `;
};


const qtyStepper = (inputAttrs, value, max = 999) => `
  <div class="qty-stepper">
    <button type="button" onclick="event.preventDefault();event.stopPropagation();adjustQtyButton(this,-1)" aria-label="수량 줄이기">−</button>
    <input type="number" min="1" max="${Math.max(1, num(max))}" value="${Math.max(1, num(value))}" ${inputAttrs} readonly>
    <button type="button" onclick="event.preventDefault();event.stopPropagation();adjustQtyButton(this,1)" aria-label="수량 늘리기">+</button>
  </div>
`;

window.adjustQtyButton = (button, delta) => {
  const wrap = button.closest('.qty-stepper');
  const input = wrap?.querySelector('input');
  if (!input) return;
  // input의 min 속성을 존중한다 (방 마감 보충 입력은 0부터 시작).
  const min = Math.max(0, num(input.min === "" ? 1 : input.min));
  const max = Math.max(min, num(input.max || 9999));
  const next = Math.min(max, Math.max(min, num(input.value || 0) + delta));
  input.value = next;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
};

const productCheckItem = (item) => `
  <label class="check-card use-card">
    <input type="checkbox" value="${item.id}" data-use-product="${item.id}" ${!isVendorManagedProduct(item) && !isUnconfirmedStock(item) && num(item.stock) < 1 ? "disabled" : ""}>
    <span>${escapeHtml(item.name)}<br><span class="muted">${escapeHtml(item.company || item.category)} · ${escapeHtml(stockDisplay(item))}${item.subcategory ? ` · ${escapeHtml(item.subcategory)}` : ""}${isVendorManagedProduct(item) ? " · 업체관리 · 재고차감 제외" : ""}</span></span>
    ${qtyStepper(`data-use-qty="${item.id}" aria-label="${escapeHtml(item.name)} 사용 수량"`, 1, (isVendorManagedProduct(item) || isUnconfirmedStock(item)) ? 999 : Math.max(1, num(item.stock)))}
  </label>
`;

let syncProductFields = null;
let syncSurgeryDoctorScope = null;
let filterRuleOptions = null;
let usageRuleListFilterFromForm = null;

let productsModule = null;
const getProductsModule = () => {
  if (!window.createProductsModule) throw new Error("제품관리 모듈을 불러오지 못했습니다.");
  if (!productsModule) {
    productsModule = window.createProductsModule({
      getState: () => state,
      getImplantVendors: () => implantVendors,
      setSyncProductFields: (handler) => { syncProductFields = handler; },
      setProductFormDirty: (dirty) => { productFormDirty = dirty; },
      canManageSettings,
      renderGroupedProducts,
      productCompanyOptions,
      implantVendorById,
      productById,
      productSortOrderValue,
      nextNonpaySortOrder,
      productMovementCounts,
      reconcileProductStocks,
      isVendorManagedProduct,
      today,
      receiptDateValue,
      receiptStockDelta,
      render,
      saveState,
      uid,
      num
    });
  }
  return productsModule;
};

const renderProducts = () => getProductsModule().renderProducts();
const bindProducts = () => getProductsModule().bindProducts();

let departmentsModule = null;
const getDepartmentsModule = () => {
  if (!window.createDepartmentsModule) throw new Error("과/수술관리 모듈을 불러오지 못했습니다.");
  if (!departmentsModule) {
    departmentsModule = window.createDepartmentsModule({
      getState: () => state,
      getApp: () => app,
      setSyncSurgeryDoctorScope: (handler) => { syncSurgeryDoctorScope = handler; },
      auditUpdateFields,
      renameDoctorPatterns: (target, oldName, name) => {
        const records = new Map((target.prescriptionPatternSettings || []).map(p => [p.id, p]));
        window.ORPrescriptionAdmin.effective(window.ORPrescriptionPatterns?.patterns, target.prescriptionPatternSettings, true)
          .filter(p => p.doctorCode === oldName).forEach(p => records.set(p.id, {...records.get(p.id), id:p.id, doctorCode:name, ...auditUpdateFields(), updatedAt:new Date().toISOString()}));
        target.prescriptionPatternSettings = [...records.values()];
      },
      departmentOptions,
      departmentNames,
      departmentCode,
      byName,
      escapeHtml,
      alphaFirstCompare,
      inferSurgeryDepartment,
      isCommonSurgery,
      surgeryDoctorIds,
      departmentById,
      surgeryById,
      uid,
      render,
      saveState,
      sameId
    });
  }
  return departmentsModule;
};

const renderDoctors = () => getDepartmentsModule().renderDoctors();
const renderSurgeries = () => getDepartmentsModule().renderSurgeries();
const bindDoctors = () => getDepartmentsModule().bindDoctors();
const bindSurgeries = () => getDepartmentsModule().bindSurgeries();

const departmentPriority = (name) => {
  if (name === "NS") return 0;
  if (name === "OS") return 1;
  return 2;
};

const departmentCompare = (left, right) => departmentPriority(left) - departmentPriority(right) || alphaFirstCompare(left, right);

const departmentNames = () => [...new Set(state.doctors.map((item) => departmentCode(item.name)).filter(Boolean))]
  .sort(departmentCompare);

const departmentOptions = (selected = "") => departmentNames()
  .map((name) => `<option value="${escapeHtml(name)}" ${name === selected ? "selected" : ""}>${escapeHtml(name)}</option>`)
  .join("");

const landingReceiptKey = (usageId, productId) => `${usageId}::${productId}`;

const landingReceiptByLine = () => {
  const map = new Map();
  state.receipts
    .filter((item) => item.type === "landing")
    .forEach((item) => map.set(landingReceiptKey(item.usageId, item.productId), item));
  return map;
};

const landingUsageLines = (includeReceived = true) => {
  const received = landingReceiptByLine();
  return state.usages.flatMap((usage) => {
    const counts = (usage.productIds || []).reduce((map, productId) => {
      map.set(productId, (map.get(productId) || 0) + 1);
      return map;
    }, new Map());
    return Array.from(counts.entries()).map(([productId, qty]) => {
    const product = productById(productId);
    if (!product || ["비급여", "약물"].includes(productCategory(product.category)) || isPurchaseProduct(product)) return null;
    // 업체관리품은 업체가 장부를 관리하므로 랜딩 입고 확인 대상에서 제외한다.
    if (isVendorManagedProduct(product)) return null;
    const receipt = received.get(landingReceiptKey(usage.id, productId));
    if (!includeReceived && receipt) return null;
    return { usage, product, receipt, qty };
  });
  }).filter(Boolean);
};

const shortCompactDate = (date = "") => String(date || "").replace(/-/g, "").slice(2) || "-";
const landingImplantPatientNo = (usageId) => {
  const records = implantRecordsForUsage(usageId);
  const patientNo = records.find((record) => implantPatientNoText(record))?.patientNo || records[0]?.patientNo || "";
  return patientNo ? `#${patientNo}` : "미마감";
};
const landingReceiptUsage = (receipt) => receipt?.usageId ? state.usages.find((item) => sameId(item.id, receipt.usageId)) : null;
const landingReceiptLineSummary = (receipt) => {
  const usage = landingReceiptUsage(receipt);
  const date = receipt?.usageDate || usage?.date || receiptDateValue(receipt);
  const patientNo = landingImplantPatientNo(receipt?.usageId);
  const caseText = receipt?.caseNo || caseLabel(usage) || "-";
  return `${shortCompactDate(date)} · ${patientNo} · ${caseText} · ${Math.max(1, num(receipt?.qty))}개`;
};
let landingBoardOpenKeys = new Set();
const landingBoardOpenAttr = (key) => landingBoardOpenKeys.has(key) ? "open" : "";
const captureLandingBoardOpenState = () => {
  landingBoardOpenKeys = new Set(
    Array.from(app.querySelectorAll("[data-landing-open-key][open]"))
      .map((detail) => detail.dataset.landingOpenKey)
      .filter(Boolean)
  );
};

const renderLandingBoard = () => {
  const lines = landingUsageLines(false);
  if (!lines.length) return `<div class="empty">랜딩 입고 확인 대상이 없습니다.</div>`;
  const companies = [...new Set(lines.map((line) => line.product.company || "업체 없음"))].sort(alphaFirstCompare);
  return companies.map((company) => {
    const companyLines = lines.filter((line) => (line.product.company || "업체 없음") === company);
    const pendingCount = companyLines.filter((line) => !line.receipt).length;
    const categoryLabels = [...new Set(companyLines.map((line) => productCategoryLabel(line.product.category)))].sort(alphaFirstCompare).join(", ");
    const productIds = [...new Set(companyLines.map((line) => line.product.id))]
      .sort((a, b) => alphaFirstCompare(productById(a)?.name || "", productById(b)?.name || ""));
    const companyKey = `company:${company}`;
    return `
      <details class="item" data-landing-open-key="${escapeHtml(companyKey)}" ${landingBoardOpenAttr(companyKey)}>
        <summary><span>${escapeHtml(company)} 랜딩 입고</span><span class="pill">${pendingCount ? `대기 ${pendingCount}` : "완료"}</span></summary>
        <div class="details-body">
          <div class="meta"><span>${escapeHtml(categoryLabels)}</span></div>
          ${pendingCount ? `<div class="actions"><button type="button" data-receive-company="${escapeHtml(company)}">업체 전체 랜딩 입고</button></div>` : ""}
          ${productIds.map((productId) => {
            const product = productById(productId);
            const productLines = companyLines
              .filter((line) => line.product.id === productId)
              .sort((a, b) => alphaFirstCompare(a.usage.date, b.usage.date) || (num(a.usage.caseRoom) - num(b.usage.caseRoom)) || (num(a.usage.caseOrder) - num(b.usage.caseOrder)));
            const productPending = productLines.filter((line) => !line.receipt).length;
            const productKey = `product:${company}:${productId}`;
            return `
              <details class="item" data-landing-open-key="${escapeHtml(productKey)}" ${landingBoardOpenAttr(productKey)}>
                <summary><span>${escapeHtml(product?.name || "삭제된 제품")}</span><span class="pill">${productPending ? `대기 ${productPending}` : "완료"}</span></summary>
                <div class="details-body">
                  <div class="meta"><span>${escapeHtml(productCategoryLabel(product?.category))}${product?.subcategory ? ` · ${escapeHtml(product.subcategory)}` : ""}</span></div>
                  ${productLines.map(landingLineItem).join("")}
                </div>
              </details>
            `;
          }).join("")}
        </div>
      </details>
    `;
  }).join("");
};

const landingLineItem = ({ usage, product, receipt, qty }) => `
  <div class="item landing-line ${receipt ? "received" : "pending"}">
    <div class="compact-line">
      <div class="compact-main">${escapeHtml(shortCompactDate(usage.date))} · ${escapeHtml(landingImplantPatientNo(usage.id))} · ${escapeHtml(caseLabel(usage) || "-")} · ${Math.max(1, num(qty))}개</div>
      <div class="compact-meta">${escapeHtml(product?.name || "삭제된 제품")}${product?.subcategory ? ` · ${escapeHtml(product.subcategory)}` : ""}</div>
      <div class="compact-meta">${receipt ? `입고 ${escapeHtml(receipt.date)} · ${num(receipt.qty)}개 · 입고자: ${escapeHtml(auditUserText(receipt) || "-")} · 입고시각: ${escapeHtml(auditTimeText(receipt))}` : "입고 대기"}</div>
      <span class="pill ${receipt ? "" : "low"}">${receipt ? "확인" : "대기"}</span>
      ${receipt ? "" : `<div class="compact-actions"><button type="button" data-receive-landing="${usage.id}::${product.id}">입고 확인</button></div>`}
    </div>
  </div>
`;

const receiptHistoryFiltersHtml = (prefix) => `
  <div class="row three receipt-history-filter">
    <div class="receipt-search-cell">
      <label for="${prefix}Search">제품명 검색</label>
      <input id="${prefix}Search" autocomplete="off" placeholder="제품명 입력">
      <div class="receipt-search-menu" id="${prefix}ProductMenu" hidden></div>
    </div>
    <div>
      <label for="${prefix}Start">시작일</label>
      <input id="${prefix}Start" type="date">
    </div>
    <div>
      <label for="${prefix}End">종료일</label>
      <input id="${prefix}End" type="date">
    </div>
  </div>
  <div class="actions receipt-history-tools">
    <div class="actions">
      <button class="secondary" type="button" data-receipt-quick="7" data-receipt-prefix="${prefix}">최근 7일</button>
      <button class="secondary" type="button" data-receipt-quick="30" data-receipt-prefix="${prefix}">최근 30일</button>
      <button class="secondary" type="button" data-receipt-reset data-receipt-prefix="${prefix}">초기화</button>
    </div>
    <div class="actions">
      <button class="secondary" type="button" data-export-receipt-history>엑셀 저장</button>
    </div>
  </div>
`;

const receiptHistoryLineHtml = (receipt, manager) => {
  const product = receiptProduct(receipt);
  const name = receiptProductName(receipt);
  const meta = receiptProductMeta(receipt);
  const date = receiptDateValue(receipt);
  const receiverBadge = receipt.type === "nonpay" && auditRoleLabel(receipt) === "입고담당자"
    ? `<span class="receipt-role-badge" title="입고담당자가 비급여 입고관리에서 입력한 기록입니다.">입고담당자 입력</span>`
    : "";
  return `
    <div class="item receipt-history-card compact" data-receipt-row="${escapeHtml(receipt.id)}">
      <div class="receipt-history-head">
        <span class="receipt-type-badge ${receipt.type === "loan" ? "loan" : receiptHistoryTypeMatches(receipt, "landing") ? "landing" : "nonpay"}">${escapeHtml(receiptTypeLabel(receipt))}</span>
        <div class="receipt-history-name">
          ${escapeHtml(receipt.type === "landing" ? landingReceiptLineSummary(receipt) : name)}
          <span>${escapeHtml([meta, receipt.memo ? `메모: ${receipt.memo}` : "", receipt.type === "loan" ? `대여: ${receipt.loanDepartment || "-"}` : ""].filter(Boolean).join(" · ") || "-")}</span>
        </div>
        <strong class="receipt-qty">${num(receipt.qty).toLocaleString()} ${escapeHtml(receipt.stockUnit || product?.stockUnit || '개')}</strong>
        ${receiverBadge}
        ${manager ? `<div class="compact-actions receipt-row-actions">
          <button class="secondary" type="button" data-edit-receipt="${escapeHtml(receipt.id)}">수정</button>
          <button class="danger" type="button" data-delete-receipt="${escapeHtml(receipt.id)}">삭제</button>
        </div>` : ""}
      </div>
      <form class="receipt-edit-form" data-edit-receipt-form="${escapeHtml(receipt.id)}" hidden>
        <div class="row three">
          <div>
            <label for="receiptEditDate-${escapeHtml(receipt.id)}">입고일</label>
            <input id="receiptEditDate-${escapeHtml(receipt.id)}" type="date" value="${escapeHtml(date)}" data-receipt-edit-date required>
          </div>
          <div>
            <label for="receiptEditQty-${escapeHtml(receipt.id)}">입고수량 (${escapeHtml(receipt.stockUnit || product?.stockUnit || '개')} 기준)</label>
            <input id="receiptEditQty-${escapeHtml(receipt.id)}" type="number" min="1" value="${num(receipt.qty) || 1}" data-receipt-edit-qty required>
          </div>
          <div>
            <label for="receiptEditProduct-${escapeHtml(receipt.id)}">제품명</label>
            <input id="receiptEditProduct-${escapeHtml(receipt.id)}" value="${escapeHtml(product?.name || receipt.productName || name)}" readonly>
          </div>
        </div>
        <label for="receiptEditMemo-${escapeHtml(receipt.id)}">메모</label>
        <textarea id="receiptEditMemo-${escapeHtml(receipt.id)}" class="memo-input" data-receipt-edit-memo placeholder="메모">${escapeHtml(receipt.memo || "")}</textarea>
        <div class="actions">
          <button type="submit">수정 저장</button>
          <button class="secondary" type="button" data-cancel-edit-receipt="${escapeHtml(receipt.id)}">취소</button>
        </div>
      </form>
    </div>
  `;
};

const renderLandingReceiptHistoryList = (receipts, manager) => {
  const dateGroups = receipts.reduce((groups, receipt) => {
    const date = receiptDateValue(receipt) || "날짜 없음";
    if (!groups.has(date)) groups.set(date, []);
    groups.get(date).push(receipt);
    return groups;
  }, new Map());
  return `
    <div class="receipt-history-list">
      ${Array.from(dateGroups.entries()).map(([groupDate, groupReceipts]) => {
    const productGroups = groupReceipts.reduce((groups, receipt) => {
      const key = receipt.productId || receiptProductName(receipt);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(receipt);
      return groups;
    }, new Map());
    return `
        <section class="receipt-date-group">
          <div class="receipt-date-head">
            <strong>${escapeHtml(groupDate)}</strong>
            <span>${groupReceipts.length.toLocaleString()}건 · ${groupReceipts.reduce((sum, receipt) => sum + Math.max(1, num(receipt.qty)), 0).toLocaleString()}개</span>
          </div>
          ${Array.from(productGroups.entries()).map(([, productReceipts]) => {
      const first = productReceipts[0];
      const name = receiptProductName(first);
      const meta = receiptProductMeta(first);
      return `
            <details class="receipt-product-group">
              <summary>
                <span>${escapeHtml(name)}</span>
                <span class="pill">${productReceipts.length}건 · ${productReceipts.reduce((sum, receipt) => sum + Math.max(1, num(receipt.qty)), 0)}개</span>
              </summary>
              <div class="receipt-product-body">
                ${meta ? `<div class="compact-meta">${escapeHtml(meta)}</div>` : ""}
                ${productReceipts.map((receipt) => receiptHistoryLineHtml(receipt, manager)).join("")}
              </div>
            </details>
          `;
    }).join("")}
        </section>
      `;
  }).join("")}
    </div>
  `;
};

const renderReceiptHistoryList = (start = "", end = "", query = "", type = "nonpay") => {
  const receipts = filteredReceipts(start, end, query, type);
  const manager = canManageReceipts();
  if (!receipts.length) return `<div class="empty">조회된 입고이력이 없습니다.</div>`;
  if (type === "landing") return renderLandingReceiptHistoryList(receipts, manager);
  const receiptGroups = receipts.reduce((groups, receipt) => {
    const date = receiptDateValue(receipt) || "날짜 없음";
    if (!groups.has(date)) groups.set(date, []);
    groups.get(date).push(receipt);
    return groups;
  }, new Map());
  return `
    <div class="receipt-history-list">
      ${Array.from(receiptGroups.entries()).map(([groupDate, groupReceipts]) => `
        <section class="receipt-date-group">
          <div class="receipt-date-head">
            <strong>${escapeHtml(groupDate)}</strong>
            <span>${groupReceipts.length.toLocaleString()}건 · ${groupReceipts.reduce((sum, receipt) => sum + Math.max(1, num(receipt.qty)), 0).toLocaleString()}개</span>
          </div>
          ${groupReceipts.map((receipt) => receiptHistoryLineHtml(receipt, manager)).join("")}
        </section>
      `).join("")}
    </div>
  `;
};

const renderReceiptHistory = () => renderReceiptHistoryList("", "", "", "nonpay");

let usageRulesModule = null;
const getUsageRulesModule = () => {
  if (!window.createUsageRulesModule) throw new Error("수술별 사용관리 모듈을 불러오지 못했습니다.");
  if (!usageRulesModule) {
    usageRulesModule = window.createUsageRulesModule({
      getState: () => state,
      getApp: () => app,
      setFilterRuleOptions: (handler) => { filterRuleOptions = handler; },
      setUsageRuleListFilterFromForm: (handler) => { usageRuleListFilterFromForm = handler; },
      departmentNames,
      departmentCompare,
      departmentCode,
      departmentById,
      surgeryById,
      inferSurgeryDepartment,
      isCommonSurgery,
      visibleSurgeriesFor,
      productById,
      productCategory,
      productCategoryLabel,
      productDisplaySort,
      isVendorManagedProduct,
      qtyStepper,
      PRODUCT_CATEGORIES,
      alphaFirstCompare,
      normalizedName,
      byName,
      escapeHtml,
      sameId,
      uid,
      num,
      render,
      saveState
    });
  }
  return usageRulesModule;
};

const renderUsageRules = () => getUsageRulesModule().renderUsageRules();
const bindUsageRules = () => getUsageRulesModule().bindUsageRules();
const ruleItems = (rule) => getUsageRulesModule().ruleItems(rule);

let receiptsModule = null;
const getReceiptsModule = () => {
  if (!window.createReceiptsModule) throw new Error("입고관리 모듈을 불러오지 못했습니다.");
  if (!receiptsModule) {
    receiptsModule = window.createReceiptsModule({
      getState: () => state,
      getApp: () => app,
      getCurrentReceiptView: () => currentReceiptView,
      setCurrentReceiptView: (view) => { currentReceiptView = view; },
      canRegisterNonpayReceipts,
      canManageLandingReceipts,
      canManageReceipts,
      currentUserRole,
      productCategory,
      productCategoryLabel,
      productDisplaySort,
      escapeHtml,
      num,
      renderLandingBoard,
      receiptHistoryFiltersHtml,
      renderReceiptHistory,
      renderReceiptHistoryList,
      receiptProduct,
      receiptProductName,
      receiptDateValue,
      receiptStockDelta,
      captureLandingBoardOpenState,
      sameId,
      today,
      auditUpdateFields,
      auditCreateFields,
      reconcileProductStocks,
      isVendorManagedProduct,
      render,
      saveState,
      normalizedName,
      byName,
      exportReceiptHistory,
      productById,
      uid,
      landingUsageLines
    });
  }
  return receiptsModule;
};

const renderReceipts = () => getReceiptsModule().renderReceipts();
const bindReceipts = () => getReceiptsModule().bindReceipts();

const filteredImplantRecords = (date, caseNo, patientNo) => getImplantsModule().filteredImplantRecords(date, caseNo, patientNo);

const implantRecordsForDate = (date) => sortImplantRecords(implantRecords.filter((record) => implantRecordDate(record) === date));
const implantPhotoViewSrc = (photo) => getImplantsModule().implantPhotoViewSrc(photo);
const implantPhotoRotationStyle = (photo) => getImplantsModule().implantPhotoRotationStyle(photo);
const implantPhotoNeedsStorageRetry = (photo) => getImplantsModule().implantPhotoNeedsStorageRetry(photo);
const implantPhotoStatusStats = (records) => getImplantsModule().implantPhotoStatusStats(records);
const implantPhotoProblemRows = (records) => getImplantsModule().implantPhotoProblemRows(records);
const implantSendStatusLabel = (status = "pending") => getImplantsModule().implantSendStatusLabel(status);
const implantSendStatusClass = (status = "pending") => getImplantsModule().implantSendStatusClass(status);

const assignImplantPatientNosForDate = async (date) => {
  if (!canAssignImplantPatientNo()) return 0;
  if (!date) throw new Error("날짜를 선택해 주세요.");
  const targets = sortImplantRecords(implantRecordsForDate(date));
  const updates = [];
  const assignedAt = new Date().toISOString();
  targets.forEach((record, index) => {
    const patientNo = String(index + 1);
    record.patientNo = patientNo;
    record.patientNoAssignedAt = assignedAt;
    record.closedAt = assignedAt;
    record.editUnlocked = false;
    updates.push(setDoc(doc(db, "implantRecords", record.id), {
      patientNo,
      patientNoAssignedAt: assignedAt,
      closedAt: assignedAt,
      editUnlocked: false,
      updatedAt: new Date().toISOString(),
      ...auditUpdateFields()
    }, { merge: true }));
  });
  await Promise.all(updates);
  return targets.length;
};

const clearImplantPatientNosForDate = async (date) => {
  if (!canAssignImplantPatientNo()) return 0;
  if (!date) throw new Error("날짜를 선택해 주세요.");
  const targets = implantRecordsForDate(date).filter((record) =>
    implantPatientNoText(record) || record.closedAt || record.patientNoAssignedAt || record.editUnlocked === true
  );
  const clearedAt = new Date().toISOString();
  await Promise.all(targets.map((record) => {
    record.patientNo = "";
    record.patientNoAssignedAt = null;
    record.patientNoManuallyEditedAt = null;
    record.closedAt = null;
    record.editUnlocked = false;
    return setDoc(doc(db, "implantRecords", record.id), {
      patientNo: "",
      patientNoAssignedAt: null,
      patientNoManuallyEditedAt: null,
      closedAt: null,
      editUnlocked: false,
      patientNoClearedAt: clearedAt,
      patientNoClearReason: "manualDateReset",
      updatedAt: clearedAt,
      ...auditUpdateFields()
    }, { merge: true });
  }));
  return targets.length;
};

const implantDescriptionText = (record) => getImplantsModule().implantDescriptionText(record);
const implantLedgerRows = (records) => getImplantsModule().implantLedgerRows(records);

const implantLedgerTableHtml = (records) => getImplantsModule().implantLedgerTableHtml(records);

const exportImplantLedgerExcel = (date) => {
  const records = implantRecordsForDate(date);
  if (!records.length) {
    alert("엑셀로 저장할 임플란트 기록이 없습니다.");
    return;
  }
  downloadExcel(
    `임플란트장부_${date || "all"}.xlsx`,
    ["날짜", "번호", "케이스", "수술명", "원장코드", "저장자", "저장시각", "업체", "사용분", "사진수"],
    implantLedgerRows(records)
  );
};

const safeBackupFileName = (value) => getImplantsModule().safeBackupFileName(value);
const downloadBytes = (filename, bytes, type = "application/octet-stream") => {
  const blob = new Blob([bytes], { type });
  downloadBlob(filename, blob);
};
const downloadBlob = (filename, blob) => {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    link.remove();
  }, 0);
};
const exportImplantMonthlyBackup = (month, onProgress) => getImplantsModule().exportImplantMonthlyBackup(month, onProgress);

const implantSendMessage = (date, vendorName, lines) => getImplantsModule().implantSendMessage(date, vendorName, lines);
const implantSendGroups = (date) => getImplantsModule().implantSendGroups(date);
const implantSendGroupStats = (group) => getImplantsModule().implantSendGroupStats(group);
const implantSendPatientGroups = (group) => getImplantsModule().implantSendPatientGroups(group);

const implantSendPhotoLedgerHtml = (group) => getImplantsModule().implantSendPhotoLedgerHtml(group);
const implantSendPrintHtml = (date, group) => getImplantsModule().implantSendPrintHtml(date, group);
const implantSendLedgerTableRowsHtml = (group, options = {}) => getImplantsModule().implantSendLedgerTableRowsHtml(group, options);
const implantSendPhotoLedgerTableHtml = (group) => getImplantsModule().implantSendPhotoLedgerTableHtml(group);
const implantSendPrintTableHtml = (date, group) => getImplantsModule().implantSendPrintTableHtml(date, group);
const implantStatementPhotoChunks = (photos = [], size = 4) => getImplantsModule().implantStatementPhotoChunks(photos, size);
const implantStatementFooterHtml = (record = {}) => getImplantsModule().implantStatementFooterHtml(record);
const implantSendStatementCardsHtml = (group) => getImplantsModule().implantSendStatementCardsHtml(group);
const implantSendStatementPrintHtml = (date, group) => getImplantsModule().implantSendStatementPrintHtml(date, group);
const implantSendStatementPrintHtmlV2 = (date, group) => getImplantsModule().implantSendStatementPrintHtmlV2(date, group);

const implantSendPanelHtml = (date) => getImplantsModule().implantSendPanelHtml(date);
const implantSendPanelOrganizedHtml = (date) => getImplantsModule().implantSendPanelOrganizedHtml(date);

const retryImplantRecordPhotos = async (recordId, onProgress) => {
  const record = implantRecords.find((item) => sameId(item.id, recordId));
  if (!record) throw new Error("임플란트 기록을 찾을 수 없습니다.");
  let total = 0;
  let done = 0;
  let failed = 0;
  (record.implants || []).forEach((implant) => {
    total += (implant.photos || []).filter(implantPhotoNeedsStorageRetry).length;
  });
  notifyImplantPhotoUpload(onProgress, done, total, failed);
  const implants = [];
  for (const implant of record.implants || []) {
    const photos = [];
    const photoUploadErrors = [];
    let retried = 0;
    for (const photo of implant.photos || []) {
      if (!implantPhotoNeedsStorageRetry(photo)) {
        photos.push(cleanImplantPhotoPayload(photo));
        continue;
      }
      retried += 1;
      try {
        photos.push(await uploadImplantPhoto(record.id, implant.id || uid(), photo, implantRecordDate(record)));
      } catch (error) {
        photos.push(cleanImplantPhotoPayload(photo));
        photoUploadErrors.push(error.message || "사진 재업로드 실패");
        failed += 1;
      } finally {
        done += 1;
        notifyImplantPhotoUpload(onProgress, done, total, failed);
      }
    }
    implants.push({
      ...implant,
      photos,
      pendingPhotoCount: Math.max(0, num(implant.pendingPhotoCount) - retried),
      photoUploadErrors: retried ? (photoUploadErrors.length ? photoUploadErrors : []) : (implant.photoUploadErrors || [])
    });
  }
  await setDoc(doc(db, "implantRecords", record.id), {
    implants,
    hasPhotoUploadError: implants.some((implant) => (implant.photoUploadErrors || []).length),
    updatedAt: new Date().toISOString(),
    ...auditUpdateFields()
  }, { merge: true });
};

const updateImplantSendGroupStatus = async (date, vendor, status) => {
  const allowed = new Set(["pending", "sent", "excluded", "resend"]);
  if (!allowed.has(status)) throw new Error("알 수 없는 발송 상태입니다.");
  const updates = implantRecordsForDate(date).map((record) => {
    let changed = false;
    const implants = (record.implants || []).map((implant) => {
      if ((implant.vendor || "업체 없음") !== vendor) return implant;
      changed = true;
      return {
        ...implant,
        sendStatus: status,
        sendStatusLabel: implantSendStatusLabel(status),
        sendStatusUpdatedAt: new Date().toISOString(),
        sendStatusUpdatedBy: auditUpdateFields().updatedBy
      };
    });
    if (!changed) return null;
    return setDoc(doc(db, "implantRecords", record.id), {
      implants,
      updatedAt: new Date().toISOString(),
      ...auditUpdateFields()
    }, { merge: true });
  }).filter(Boolean);
  await Promise.all(updates);
  return updates.length;
};

const implantPhotoHtml = (photo) => getImplantsModule().implantPhotoHtml(photo);
const implantPhotoStatusHtml = (implant) => getImplantsModule().implantPhotoStatusHtml(implant);
const implantPhotoStatusPanelHtml = (date) => getImplantsModule().implantPhotoStatusPanelHtml(date);
const implantRecordCardHtml = (record, options = {}) => getImplantsModule().implantRecordCardHtml(record, options);

const implantSubViewItems = () => [
  ["today", "오늘 장부"],
  ["hospital", "병원 확인용"],
  ["send", "업체 발송함"],
  ["photos", "사진 상태"],
  ["backup", "백업/보관"],
  ...(canEditImplantPatientNo() ? [["admin", "관리자"]] : [])
];
const ensureImplantSubView = () => {
  const allowed = new Set(implantSubViewItems().map(([key]) => key));
  if (!allowed.has(currentImplantSubView)) currentImplantSubView = "today";
  return currentImplantSubView;
};
const implantPanelVisible = (panelNames = "") => panelNames.split(/\s+/).filter(Boolean).includes(currentImplantSubView);

let implantsModule = null;
const getImplantsModule = () => {
  if (!window.createImplantsModule) throw new Error("임플란트 장부 모듈을 불러오지 못했습니다.");
  if (!implantsModule) {
    implantsModule = window.createImplantsModule({
      app,
      today,
      escapeHtml,
      implantSubViewItems,
      ensureImplantSubView,
      implantPanelVisible,
      getCurrentImplantSubView: () => currentImplantSubView,
      setCurrentImplantSubView: (value) => { currentImplantSubView = value; },
      render,
      num,
      uid,
      normalizedName,
      productCategory,
      productById,
      currentUserRole,
      alphaFirstCompare,
      implantVendorById,
      findImplantVendorByName,
      sortImplantRecords,
      surgeryById,
      departmentById,
      auditUserText,
      auditTimeText,
      currentAuditUser,
      implantRecordsForDate,
      assignImplantPatientNosForDate,
      clearImplantPatientNosForDate,
      exportImplantLedgerExcel,
      showSaveToast,
      saveDoneToast,
      saveErrorToast,
      implantPatientNoText,
      showImplantPhotoModal,
      hideImplantPhotoModal,
      updateImplantSendGroupStatus,
      setButtonBusy,
      downloadBlob,
      downloadBytes,
      zipFiles,
      xlsxWorkbook,
      retryImplantRecordPhotos,
      setDoc,
      doc,
      db,
      deleteDoc,
      getImplantRecords: () => implantRecords,
      setImplantRecords: (nextRecords) => { implantRecords = nextRecords; },
      sameId,
      implantRecordDate,
      auditUpdateFields
    });
  }
  return implantsModule;
};

let implantVendorsModule = null;
const getImplantVendorsModule = () => {
  if (!window.createImplantVendorsModule) throw new Error("임플란트 업체관리 모듈을 불러오지 못했습니다.");
  if (!implantVendorsModule) {
    implantVendorsModule = window.createImplantVendorsModule({
      getState: () => state,
      getApp: () => app,
      getImplantVendors: () => implantVendors,
      getDb: () => db,
      getDocFn: () => doc,
      getSetDoc: () => setDoc,
      implantVendorById,
      alphaFirstCompare,
      escapeHtml,
      uid,
      auditUpdateFields,
      auditCreateFields,
      sameId,
      normalizedName,
      saveState
    });
  }
  return implantVendorsModule;
};

const renderImplantVendors = () => getImplantVendorsModule().renderImplantVendors();
const bindImplantVendors = () => getImplantVendorsModule().bindImplantVendors();

let usageEntryModule = null;
const getUsageEntryModule = () => {
  if (!window.createUsageEntryModule) throw new Error("사용입력 모듈을 불러오지 못했습니다.");
  if (!usageEntryModule) {
    usageEntryModule = window.createUsageEntryModule({
      getState: () => state,
      pendingUsagesOpen,
      getApp: () => app,
      num,
      departmentById,
      surgeryById,
      escapeHtml,
      patientDisplayName,
      today,
      formatDateTime,
      productCategory,
      productById,
      isVendorManagedProduct,
      isUnconfirmedStock,
      stockDisplay,
      productCategoryLabel,
      qtyStepper,
      implantPhotoViewSrc,
      implantPhotoRotationStyle,
      implantVendorOptions,
      uid,
      currentAuditUser,
      alphaFirstCompare,
      normalizedName,
      patientIdText,
      inferSurgeryDepartment,
      usageProductItems,
      canModifyUsageRecord,
      implantVendorEntriesMatch,
      mergeImplantDescriptionLines,
      implantVendorById,
      cleanImplantPhotoPayload
    });
  }
  return usageEntryModule;
};

const pendingUsageSummary = (item) => getUsageEntryModule().pendingUsageSummary(item);
const renderPendingUsageList = () => getUsageEntryModule().renderPendingUsageList();

const renderOcsLedger = usage => {
  if(!usage)return '';
  const record=implantRecordsForUsage(usage.id).find(r=>r.ocsManaged);
  if(!record)return '';
  return `<section id="ocsLedger" class="card"><h3>수술별 업체 장부</h3><p class="helper">사용량과 함께 저장된 장부입니다. 업체별 모아보기·전송 자료에 포함됩니다. 환자정보가 없는 라벨 사진만 추가해 주세요.</p>${record.implants.map(i=>`<div><strong>${escapeHtml(i.vendor)}</strong><p style="white-space:pre-wrap">${escapeHtml(i.description)}</p><p>라벨 사진 ${(i.photos||[]).length}장</p><input type="file" accept="image/*" multiple data-ocs-ledger-photo="${escapeHtml(i.id)}" aria-label="${escapeHtml(i.vendor)} 장부 라벨 사진 추가"></div>`).join('')}<p id="ocsLedgerStatus" role="status"></p></section>`;
};
const bindOcsLedger = usage => {
  document.querySelectorAll('[data-ocs-ledger-photo]').forEach(input=>input.addEventListener('change',async()=>{
    const files=Array.from(input.files||[]);if(!files.length)return;
    const record=implantRecordsForUsage(usage.id).find(r=>r.ocsManaged),implantId=input.dataset.ocsLedgerPhoto;
    const status=document.getElementById('ocsLedgerStatus');input.disabled=true;
    try{
      if(!record||!canModifyImplantRecord(record))throw Error('장부 수정 권한을 확인해 주세요.');
      const uploaded=[];
      for(const file of files){const photo={id:uid(),file:new File([file],'label.jpg',{type:file.type}),name:'라벨 사진',rotation:0};uploaded.push(await uploadImplantPhoto(record.id,implantId,photo,record.surgeryDate));}
      await runTransaction(db,async tx=>{
        const ledgerRef=doc(db,'implantRecords',record.id),snap=await tx.get(ledgerRef),latest=snap.data();
        if(!snap.exists()||!canModifyImplantRecord(latest))throw Error('장부가 삭제되었거나 잠겼습니다.');
        const implant=latest.implants.find(i=>i.id===implantId);if(!implant)throw Error('업체 항목이 변경되었습니다.');
        implant.photos=[...(implant.photos||[]),...uploaded];tx.set(ledgerRef,{...latest,updatedAt:new Date().toISOString(),updatedBy:currentAuditUser()});
      });
      status.textContent=`사진 ${uploaded.length}장 저장 완료.`;input.value='';
    }catch(error){status.textContent='사진 저장 실패: '+error.message+' · 사용량과 재고 저장은 유지됩니다. 사진을 다시 선택해 주세요.';}
    finally{input.disabled=false;}
  }));
};
const prepareOcsLedgerWrites=(request,records=null)=>async(tx,remote,next)=>{
  if(!records && !implantRecordsLoaded)throw Error("업체 장부를 불러오는 중입니다. 잠시 후 다시 저장해 주세요.");
  const usage=next.usages.find(u=>u.id===request.id);
  const existingRecords=(records||implantRecords).filter(r=>sameId(r.usageId,request.id));
  if(existingRecords.length>1)throw Error("이 케이스의 장부가 여러 건입니다. 먼저 확인해 주세요.");
  const ledgerRef=doc(db,"implantRecords",existingRecords[0]?.id||"ocs_"+request.id);
  const snap=await tx.get(ledgerRef);
  const existing=snap.exists()?snap.data():null;
  const record=window.OROcsLedger.build({existing,usage,products:next.products,doctor:next.doctors.find(d=>d.id===usage.doctorId),actor:currentAuditUser(),at:request.at,vendorFor:p=>{const v=implantVendorSelectionForProduct(p);return {vendorId:v.vendorId==="__custom__"?"":v.vendorId||"",vendor:implantDraftVendorName(v)||p.company||""};}});
  return ()=>{if(record)tx.set(ledgerRef,record);};
};
let ocsModule = null;
const getOcsModule = () => {
  if (!ocsModule) ocsModule = window.createOcsModule({
    getState:()=>state,escapeHtml,today,uid,saveState,validateCase:caseNumberValidationMessage,
    canEdit:canEditUsage,canManage:canManageSettings,canModify:canModifyUsageRecord,
    actor:currentAuditUser,stockUnconfirmed:isUnconfirmedStock,
    storageSeparated:()=>!!storageMeta,
    ledgerWrites:request=>prepareOcsLedgerWrites(request),
    ledgerHtml:record=>renderOcsLedger(record),
    bindLedger:record=>bindOcsLedger(record),
    otherFormDirty:()=>currentView==='use' && useEntryDirty,
    saved:id=>{useEntryDirty=false;editEntryDirty=false;pendingEditUsageId=id;currentView='edit';render();},
    back:()=>{pendingEditUsageId='';editEntryDirty=false;currentView='history';render();}
  });
  return ocsModule;
};
const renderUse = () => `
  <section class="grid">
    ${getOcsModule().render()}
    ${renderPendingUsageList()}
    <details id="manualUseEntry"><summary>직접 입력 · OCS에 없는 품목 / 인체조직·임플란트 장부</summary>
    <form class="card" id="useForm">
      <div class="use-form-head">
        <h2>사용입력</h2>
        <button class="secondary" type="button" id="resetUseEntryForm">새 케이스 입력</button>
      </div>
      <div class="row four">
        <div>
          <label for="useDate">사용일</label>
          <input id="useDate" type="date" value="${today()}" required>
        </div>
        <div>
          <label for="caseRoom">수술실</label>
          <select id="caseRoom" required>
            <option value="">선택</option>
            ${Array.from({ length: CASE_ROOM_COUNT }, (_, i) => `<option value="${i + 1}">${i + 1}번방</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="caseOrder">오늘 순서</label>
          <input id="caseOrder" type="number" min="1" max="99" inputmode="numeric" required placeholder="1">
          <div class="helper">케이스 번호(수술실-순서)로 저장됩니다. 환자명·등록번호는 입력하지 마세요.</div>
        </div>
        <div>
          <label>비급여 제한</label>
          <button class="secondary" type="button" id="useRestrictNonpay" data-restrict="false">비급여 제한 꺼짐</button>
        </div>
      </div>
      <div class="row two use-surgery-selector-row">
        <div>
          <label for="useDepartment">과</label>
          <select id="useDepartment" required>
            <option value="">과 선택</option>
            ${departmentNames().map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="useDoctor">원장 코드</label>
          <select id="useDoctor" required>
            <option value="">원장 코드 선택</option>
            ${state.doctors.slice().sort(byName).map((item) => `<option value="${item.id}" data-department="${escapeHtml(departmentCode(item.name))}">${escapeHtml(item.name)}</option>`).join("")}
          </select>
        </div>

      </div>
      <div class="prescription-assist-grid">
        <section class="prescription-assist-panel">
          <div class="prescription-assist-head">
            <div>
              <strong>수술실 처치 재료 처방전</strong>
              <div class="helper">수술을 선택하면 예상 수량이 표시됩니다. 사용한 재료만 확인하고 수량을 고쳐 주세요.</div>
            </div>
            <div class="prescription-assist-head-actions">
              <span class="pill" id="usePatternCaseCount">0건</span>
              <button class="secondary prescription-edit-toggle" type="button" id="togglePrescriptionEdit" aria-expanded="false">재료 편집</button>
            </div>
          </div>
          ${window.ORSurgerySelection.controlsHtml()}
          <details id="useSurgeryAdvanced"><summary>처방 패턴 직접 선택 · 수술명 수정</summary>        <div>
          <label for="useSurgery">기존 수술 분류 (선택)</label>
          <select id="useSurgery">
            <option value="">수술 분류 선택</option>
            ${state.surgeries.slice().sort((a, b) => alphaFirstCompare(a.department || inferSurgeryDepartment(a.name), b.department || inferSurgeryDepartment(b.name)) || alphaFirstCompare(a.name, b.name)).map((item) => `<option value="${item.id}" data-department="${escapeHtml(item.department || inferSurgeryDepartment(item.name))}">${escapeHtml(item.department || inferSurgeryDepartment(item.name))} - ${escapeHtml(item.name)}</option>`).join("")}
          </select>
        </div><div class="prescription-surgery-fields">
            <div>
              <label for="usePrescriptionPattern">원장별 상세 수술</label>
              <select id="usePrescriptionPattern" disabled>
                <option value="">원장 코드를 먼저 선택하세요</option>
              </select>
            </div>
            <div>
              <label for="useSurgeryDetail">상세 수술명</label>
              <input id="useSurgeryDetail" list="useSurgeryDetailOptions" autocomplete="off" required placeholder="선택하거나 직접 입력">
            </div>
          </div>
          <datalist id="useSurgeryDetailOptions"></datalist></details>
          <div class="prescription-material-editor" id="prescriptionMaterialEditor" hidden>
            <select id="prescriptionMaterialSection" aria-label="추가할 재료 종류">
              ${["공통재료", "수술특수재료", "배액관", "봉합사", "부목·고정", "GS", "URO", "약물", "인체조직", "수술팩·행위료"].map((section) => `<option value="${section}">${section}</option>`).join("")}
            </select>
            <input id="prescriptionMaterialName" list="prescriptionOrderOptions" autocomplete="off" placeholder="품명·규격">
            <datalist id="prescriptionOrderOptions"></datalist>
            <button type="button" id="addPrescriptionMaterial">처방전에 추가</button>
            <span>추가·삭제는 이번 케이스에만 적용됩니다.</span>
          </div>
          <label for="usePrescriptionSearch">처방 재료 찾기 (처방코드·구매코드·제품명)</label><input id="usePrescriptionSearch" type="search" placeholder="예: 코드 또는 VICRYL"><p id="usePrescriptionSearchCount" class="helper" role="status"></p>
          <div id="usePrescriptionChecklist" class="prescription-checklist">
            <div class="empty">처방 패턴을 선택해 주세요.</div>
          </div>
        </section>
        <div id="useRecommendation" hidden></div>
      </div>
      <div class="card use-content-card compact-use-content">
        <div class="use-content-head">
          <h3>사용내용</h3>
          <button class="icon-search-btn" type="button" id="openUseProductSearch" aria-haspopup="dialog" aria-controls="useProductSearchModal" title="제품 검색">🔍 제품 검색</button>
        </div>
        <div id="selectedUseList" class="meta"><span>선택된 제품이 없습니다.</span></div><div id="useUnlinkedWarning" class="workflow-warning" hidden role="status"></div>
      </div>
      ${renderUseProductSearchModal()}
      ${renderImplantPhotoModal()}
      <details class="manual-product-picker">
        <summary>전체 재고 제품에서 직접 선택</summary>
        <div class="product-picker">${renderGroupedProducts(false)}</div>
      </details>
      <label class="implant-toggle" for="useImplantEnabled">
        <input id="useImplantEnabled" type="checkbox">
        <span>임플란트 기록</span>
      </label>
      <div id="implantUsePanel" class="implant-panel" hidden>
        <div class="implant-send-preview">케이스 번호, 과, 원장코드, 수술명, 수술일은 위 사용입력 정보로 자동 저장됩니다.</div>
        <div class="implant-common-photos">
          <div class="implant-common-head">
            <strong>공용 사진함</strong>
            <div class="implant-common-actions">
              <button class="secondary" type="button" id="openCommonImplantGallery">파일 선택</button>
              <button type="button" id="openCommonImplantCamera">공용 사진 찍기</button>
              <input id="commonImplantGallery" type="file" accept="image/*" multiple>
              <input id="commonImplantCamera" type="file" accept="image/*" capture="environment">
            </div>
          </div>
          <div class="muted">한 번 찍은 사진을 여러 업체에 복사한 뒤, 업체별로 따로 자르기/회전할 수 있습니다.</div>
          <div id="commonImplantPhotoList" class="implant-common-grid"></div>
        </div>
        <div id="implantVendorEntries"></div>
        <div class="actions">
          <button class="secondary" type="button" id="addImplantVendorEntry">임플란트 업체 추가</button>
        </div>
      </div>
      <div class="actions">
        <button type="button" id="saveUseDraft">확인 대기로 저장</button>
      </div>
      <div class="use-draft-panel" id="useDraftPanel" hidden>
        <div class="use-draft-head">
          <div>
            <strong>스크럽 확인 대기</strong>
            <div class="muted">임시저장 단계에서는 재고차감과 사용내역 저장을 하지 않습니다.</div>
          </div>
          <span class="use-draft-status" id="useDraftStatus">임시저장 완료</span>
        </div>
        <div class="use-draft-summary" id="useDraftSummary"></div>
        <div class="actions">
          <button class="secondary" type="button" id="editUseDraft">수정</button>
          <button type="submit" id="finalSaveUseDraft">사용 확정·재고 반영</button>
          <button class="danger" type="button" id="cancelUseDraft">임시저장 취소</button>
        </div>
      </div>
    </form>
    </details>
  </section>
`;

const usageProductItems = (usage) => Array.from((usage?.productIds || []).reduce((map, id) => {
  map.set(id, (map.get(id) || 0) + 1);
  return map;
}, new Map()).entries()).map(([productId, qty]) => ({ productId, qty }));

const renderUseItemsList = (items, target) => getUsageEntryModule().renderUseItemsList(items, target);
const useDraftSummaryHtml = (snapshot) => getUsageEntryModule().useDraftSummaryHtml(snapshot);
const selectedUseItemsFromScope = (scope) => getUsageEntryModule().selectedUseItemsFromScope(scope);
const syncRecommendControl = (productId, checked, qty = "") => getUsageEntryModule().syncRecommendControl(productId, checked, qty);
const setRestrictButtonState = (button, value) => getUsageEntryModule().setRestrictButtonState(button, value);
const setUseDraftPanelState = (options) => getUsageEntryModule().setUseDraftPanelState(options);
const draftUserText = () => getUsageEntryModule().draftUserText();
const selectedUseListHtml = (items) => getUsageEntryModule().selectedUseListHtml(items);
const useProductSearchResults = (products, query) => getUsageEntryModule().useProductSearchResults(products, query);
const productSearchResultsHtml = (results, selectedItems) => getUsageEntryModule().productSearchResultsHtml(results, selectedItems);
const productSearchEmptyQueryHtml = () => getUsageEntryModule().productSearchEmptyQueryHtml();
const noRecommendationHtml = (hasSurgerySelection) => getUsageEntryModule().noRecommendationHtml(hasSurgerySelection);
const useRecommendedItemsWithProducts = (items) => getUsageEntryModule().useRecommendedItemsWithProducts(items);
const shouldHideUseProductForRestriction = (product, productId, recommendedItems, restrictActive) => getUsageEntryModule().shouldHideUseProductForRestriction(product, productId, recommendedItems, restrictActive);
const syncRecommendProductToUseForm = (input, form) => getUsageEntryModule().syncRecommendProductToUseForm(input, form);
const syncRecommendQtyToUseForm = (input) => getUsageEntryModule().syncRecommendQtyToUseForm(input);
const searchProductQtyValue = (container, productId) => getUsageEntryModule().searchProductQtyValue(container, productId);
const clearSearchProductFromUseForm = (productId, form) => getUsageEntryModule().clearSearchProductFromUseForm(productId, form);
const applyPendingProductItemsToForm = (form, productItems) => getUsageEntryModule().applyPendingProductItemsToForm(form, productItems);
const finalSaveRecommendationCheck = (options) => getUsageEntryModule().finalSaveRecommendationCheck(options);
const sameDayPatientUsageWarning = (options) => getUsageEntryModule().sameDayPatientUsageWarning(options);
const buildFinalUsageRecord = (options) => getUsageEntryModule().buildFinalUsageRecord(options);
const useRecommendationHtml = (recommended, restrictActive, selectedItems) => getUsageEntryModule().useRecommendationHtml(recommended, restrictActive, selectedItems);
const commonImplantPhotosHtml = (photos) => getUsageEntryModule().commonImplantPhotosHtml(photos);
const emptyImplantDraft = () => getUsageEntryModule().emptyImplantDraft();
const addCommonImplantPhotosFromFiles = (photos, files) => getUsageEntryModule().addCommonImplantPhotosFromFiles(photos, files);
const cloneCommonImplantPhoto = (photo) => getUsageEntryModule().cloneCommonImplantPhoto(photo);
const commonImplantPhotoById = (photos, id) => getUsageEntryModule().commonImplantPhotoById(photos, id);
const removeCommonImplantPhotoById = (photos, id) => getUsageEntryModule().removeCommonImplantPhotoById(photos, id);
const implantDraftByIdFromList = (drafts, id) => getUsageEntryModule().implantDraftById(drafts, id);
const addImplantDraftPhotosFromFiles = (draft, files) => getUsageEntryModule().addImplantDraftPhotosFromFiles(draft, files);
const removeImplantDraftById = (drafts, id) => getUsageEntryModule().removeImplantDraftById(drafts, id);
const mergeDuplicateImplantDraftsInList = (drafts) => getUsageEntryModule().mergeDuplicateImplantDrafts(drafts);
const implantDraftPayloadFromList = (drafts, enabled) => getUsageEntryModule().implantDraftPayloadFromList(drafts, enabled);
const useDraftValidationMessage = (useItems, implantDraftPayload, prescriptionChecks) => getUsageEntryModule().useDraftValidationMessage(useItems, implantDraftPayload, prescriptionChecks);
const buildUseDraftSnapshot = (options) => getUsageEntryModule().buildUseDraftSnapshot(options);
const pendingUsagePhotoCount = (implantDraftPayload) => getUsageEntryModule().pendingUsagePhotoCount(implantDraftPayload);
const pendingUsagePhotoProgressMessage = (done, total, failed) => getUsageEntryModule().pendingUsagePhotoProgressMessage(done, total, failed);
const pendingImplantDraftsFromRecord = (pending) => getUsageEntryModule().pendingImplantDraftsFromRecord(pending);
const implantDraftPhotoPair = (drafts, value) => getUsageEntryModule().implantDraftPhotoPair(drafts, value);
const implantDraftsHtml = (drafts, commonPhotoCount) => getUsageEntryModule().implantDraftsHtml(drafts, commonPhotoCount);

const editUsagePatientsForDate = (date, filters = {}) => getUsageEntryModule().editUsagePatientsForDate(date, filters);
const editUsagePatientCardHtml = (usage, selectedId = "") => getUsageEntryModule().editUsagePatientCardHtml(usage, selectedId);
const editUsagePatientListHtml = (date, selectedId = "", filters = {}) => getUsageEntryModule().editUsagePatientListHtml(date, selectedId, filters);
const renderUseProductSearchModal = () => getUsageEntryModule().renderUseProductSearchModal();
const renderImplantPhotoModal = () => getUsageEntryModule().renderImplantPhotoModal();

const renderEditUsage = () => {
  if (!canEditUsage()) return `<div class="empty">사용내역 수정은 관리자, 책임사용자, 일반사용자만 가능합니다.</div>`;
  const pendingUsage = pendingEditUsageId ? state.usages.find((usage) => usage.id === pendingEditUsageId) : null;
  if (pendingUsage?.source === 'ocs-paste') return getOcsModule().render(pendingUsage);
  const editSelectDate = pendingUsage?.date || today();
  return `
  <section class="grid">
    <div class="card">
      <div class="use-form-head">
        <h2>케이스 사용내역 선택</h2>
        <button class="secondary" type="button" id="editBackToHistory">← 사용내역으로</button>
      </div>
      <div>
        <label for="editUsageSelectDate">사용일 선택</label>
        <input id="editUsageSelectDate" type="date" value="${escapeHtml(editSelectDate)}">
      </div>
      <input type="hidden" id="editUsageSelect" value="${escapeHtml(pendingUsage?.id || "")}">
      <div class="row two edit-patient-search-row">
        <div>
          <label for="editUsageCaseSearch">케이스 번호 검색</label>
          <input id="editUsageCaseSearch" autocomplete="off" placeholder="예: 1-1">
        </div>
      </div>
      <p class="helper">기본값은 오늘 날짜입니다. 케이스 번호(수술실-순서)를 입력하면 아래 접힌 목록이 열리고 해당 케이스만 표시됩니다.</p>
      <details class="item edit-patient-details" id="editUsagePatientDetails">
        <summary><span>케이스 목록 보기</span><span class="pill" id="editUsagePatientCount">${editUsagePatientsForDate(editSelectDate).length}</span></summary>
        <div class="details-body">
          <div id="editUsagePatientList" class="edit-patient-list">
            ${editUsagePatientListHtml(editSelectDate, pendingUsage?.id || "")}
          </div>
        </div>
      </details>
    </div>
    <form class="card" id="editUsageForm" style="display:none;">
      <h2 id="editUsageFormTitle">사용내용 수정</h2>
      <div id="editUsageLockNote"></div>
      <input type="hidden" id="editUsageId">
      <div class="row three">
        <div>
          <label for="editCaseRoom">수술실</label>
          <select id="editCaseRoom" required>
            <option value="">선택</option>
            ${Array.from({ length: CASE_ROOM_COUNT }, (_, i) => `<option value="${i + 1}">${i + 1}번방</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="editCaseOrder">오늘 순서</label>
          <input id="editCaseOrder" type="number" min="1" max="99" inputmode="numeric" required placeholder="1">
        </div>
        <div>
          <label for="editUsageDate">사용일</label>
          <input id="editUsageDate" type="date" required>
        </div>
      </div>
      <div class="row two">
        <div>
          <label for="editDepartment">과</label>
          <select id="editDepartment" required>
            <option value="">과 선택</option>
            ${departmentNames().map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join("")}
          </select>
        </div>
        <div>
          <label for="editDoctor">원장 코드</label>
          <select id="editDoctor" required>
            <option value="">원장 코드 선택</option>
            ${state.doctors.slice().sort(byName).map((item) => `<option value="${item.id}" data-department="${escapeHtml(departmentCode(item.name))}">${escapeHtml(item.name)}</option>`).join("")}
          </select>
        </div>
      </div>
      <label for="editSurgery">수술 분류</label>
      <select id="editSurgery">
        <option value="">수술 선택</option>
        ${state.surgeries.slice().sort((a, b) => alphaFirstCompare(a.department || inferSurgeryDepartment(a.name), b.department || inferSurgeryDepartment(b.name)) || alphaFirstCompare(a.name, b.name)).map((item) => `<option value="${item.id}" data-department="${escapeHtml(item.department || inferSurgeryDepartment(item.name))}">${escapeHtml(item.department || inferSurgeryDepartment(item.name))} - ${escapeHtml(item.name)}</option>`).join("")}
      </select>
      <label for="editSurgeryDetail">상세 수술명</label>
      <input id="editSurgeryDetail" list="editSurgeryDetailOptions" autocomplete="off" required placeholder="상세 수술명을 선택하거나 직접 입력">
      <datalist id="editSurgeryDetailOptions">
        ${(window.ORPrescriptionPatterns?.patterns || []).map((pattern) => `<option value="${escapeHtml(pattern.surgery)}">${escapeHtml(pattern.doctorCode)} · ${pattern.caseCount}건</option>`).join("")}
      </datalist>
      <div class="card">
        <h3>수정될 사용내용</h3>
        <div id="editSelectedUseList" class="meta"><span>선택된 제품이 없습니다.</span></div>
        <div id="editPreservedItemsNote" class="helper" hidden></div>
      </div>
      <div class="card">
        <h3>제품 검색</h3>
        <label for="editProductSearch">제품명 검색</label>
        <input id="editProductSearch" autocomplete="off" placeholder="제품명을 입력하면 바로 찾을 수 있습니다">
        <div id="editProductSearchResults" class="product-picker"></div>
      </div>
      <div class="card" id="editImplantSection" hidden>
        <h3>임플란트 기록 수정</h3>
        <p class="helper">선택한 케이스 사용내역과 연결된 임플란트 업체명·사용내용과 사진을 함께 수정합니다. 기존 사진은 유지되며, 필요하면 이 화면에서 사진을 추가하거나 기존 사진 삭제 후 새 사진으로 교체할 수 있습니다.</p>
        <div id="editImplantLockNote"></div>
        <div class="implant-common-photos" id="editCommonImplantWrap">
          <div class="implant-common-head">
            <strong>공용 사진함</strong>
            <div class="implant-common-actions">
              <button class="secondary" type="button" id="openEditCommonImplantGallery">파일 선택</button>
              <button type="button" id="openEditCommonImplantCamera">공용 사진 찍기</button>
              <input id="editCommonImplantGallery" type="file" accept="image/*" multiple>
              <input id="editCommonImplantCamera" type="file" accept="image/*" capture="environment">
            </div>
          </div>
          <div class="muted">수정 화면에서도 한 번 찍은 사진을 여러 업체에 나눠 붙일 수 있습니다.</div>
          <div id="editCommonImplantPhotoList" class="implant-common-grid"></div>
        </div>
        <div id="editImplantRows" class="implant-panel"></div>
        <div class="actions">
          <button class="secondary" type="button" id="addEditImplantRow">임플란트 업체 추가</button>
        </div>
      </div>
      <div class="modal-backdrop" id="implantPhotoModal" hidden role="dialog" aria-modal="true" aria-label="&#51076;&#54540;&#46976;&#53944; &#49324;&#51652; &#54869;&#45824;">
        <div class="search-modal-panel">
          <div class="search-modal-head">
            <h3>&#49324;&#51652; &#54869;&#51064;</h3>
            <button class="search-modal-close" type="button" id="closeImplantPhotoModal" aria-label="&#49324;&#51652; &#45803;&#44592;">&times;</button>
          </div>
          <div class="implant-crop-stage" id="implantCropStage">
            <img class="implant-modal-image" id="implantPhotoModalImage" alt="&#51076;&#54540;&#46976;&#53944; &#49324;&#51652; &#54869;&#45824;">
            <div class="implant-crop-frame" id="implantCropFrame" hidden>
              <span class="implant-crop-handle" data-crop-handle="nw"></span>
              <span class="implant-crop-handle" data-crop-handle="n"></span>
              <span class="implant-crop-handle" data-crop-handle="ne"></span>
              <span class="implant-crop-handle" data-crop-handle="e"></span>
              <span class="implant-crop-handle" data-crop-handle="se"></span>
              <span class="implant-crop-handle" data-crop-handle="s"></span>
              <span class="implant-crop-handle" data-crop-handle="sw"></span>
              <span class="implant-crop-handle" data-crop-handle="w"></span>
            </div>
          </div>
          <div class="actions" id="implantPhotoEditTools" hidden>
            <button class="secondary" type="button" id="implantModalRotate">&#54924;&#51204;</button>
            <button class="secondary" type="button" id="implantModalCrop">&#51088;&#47476;&#44592;</button>
            <button type="button" id="implantModalDone">&#50756;&#47308;</button>
          </div>
        </div>
      </div>
      <label>제품 여러 개 선택</label>
      <div class="product-picker">
        ${renderGroupedProducts(false)}
      </div>
      <div class="actions">
        <button type="submit">수정 저장</button>
        <button class="secondary" type="button" id="editUsageCancel">선택 해제</button>
        <button class="danger" type="button" id="editUsageDelete" style="display:none;">사용내역 삭제</button>
      </div>
    </form>
  </section>
`;
};

const bindEditUsage = () => {
  if (!canEditUsage()) return;
  if (document.getElementById('ocsPanel')) { getOcsModule().bind(); return; }
  // 수정 화면이 새로 그려질 때 편집 보호 상태를 초기화한다.
  editEntryDirty = false;
  // 수정은 사용내역·대시보드에서 진입하는 화면이라 전용 탭이 없다 — 돌아가기 버튼 제공.
  document.getElementById("editBackToHistory")?.addEventListener("click", () => {
    if (editEntryDirty && !confirm("수정 중인 내용이 저장되지 않았습니다. 사용내역으로 이동할까요?")) return;
    pendingEditUsageId = "";
    editEntryDirty = false;
    currentView = "history";
    render();
  });
  const dateInput = document.getElementById("editUsageSelectDate");
  const select = document.getElementById("editUsageSelect");
  const caseSearch = document.getElementById("editUsageCaseSearch");
  const patientDetails = document.getElementById("editUsagePatientDetails");
  const patientCount = document.getElementById("editUsagePatientCount");
  const form = document.getElementById("editUsageForm");
  const patientList = document.getElementById("editUsagePatientList");
  const lockNote = document.getElementById("editUsageLockNote");
  const formTitle = document.getElementById("editUsageFormTitle");
  const useDepartment = document.getElementById("editDepartment");
  const doctorSelect = document.getElementById("editDoctor");
  const surgerySelect = document.getElementById("editSurgery");
  const editSurgeryDetail = document.getElementById("editSurgeryDetail");
  const selectedList = document.getElementById("editSelectedUseList");
  const productSearch = document.getElementById("editProductSearch");
  const productSearchResults = document.getElementById("editProductSearchResults");
  const editImplantSection = document.getElementById("editImplantSection");
  const editImplantLockNote = document.getElementById("editImplantLockNote");
  const editImplantRowsWrap = document.getElementById("editImplantRows");
  const editCommonImplantPhotoList = document.getElementById("editCommonImplantPhotoList");
  const openEditCommonImplantGallery = document.getElementById("openEditCommonImplantGallery");
  const openEditCommonImplantCamera = document.getElementById("openEditCommonImplantCamera");
  const editCommonImplantGallery = document.getElementById("editCommonImplantGallery");
  const editCommonImplantCamera = document.getElementById("editCommonImplantCamera");
  const addEditImplantRow = document.getElementById("addEditImplantRow");
  const deleteButton = document.getElementById("editUsageDelete");
  // 폼 입력·사진 첨부·임플란트 행 조작이 시작되면 원격 갱신 재렌더를 연기해
  // 편집 중인 내용(첨부한 사진 포함)이 초기화되지 않게 보호한다.
  form?.addEventListener("input", () => { editEntryDirty = true; });
  form?.addEventListener("change", () => { editEntryDirty = true; });
  editImplantSection?.addEventListener("click", () => { editEntryDirty = true; });
  let editImplantRecordId = "";
  let editImplantRows = [];
  // 제품 피커에 없는 항목(비급여 방마감 전환 이전 기록, 삭제된 제품)은 수정 UI로 다룰 수 없다.
  // 그대로 보존해 두었다가 수정 저장 시 productIds에 합쳐, 기록·재고가 조용히 틀어지지 않게 한다.
  let preservedEditItems = [];
  const renderPreservedEditNote = () => {
    const note = document.getElementById("editPreservedItemsNote");
    if (!note) return;
    if (!preservedEditItems.length) {
      note.hidden = true;
      note.innerHTML = "";
      return;
    }
    const text = preservedEditItems.map((item) =>
      `${escapeHtml(productById(item.productId)?.name || "삭제된 제품")} ${item.qty}개`).join(", ");
    note.hidden = false;
    note.innerHTML = `이 기록에는 수정 화면에서 다룰 수 없는 항목이 있어 그대로 보존됩니다: ${text}`;
  };
  const editCommonImplantPhotos = [];
  let editImplantCanModify = true;
  let activeEditImplantPhotoPair = "";
  const clearEditCommonImplantPhotos = () => {
    editCommonImplantPhotos.forEach((photo) => {
      if (photo.preview) URL.revokeObjectURL(photo.preview);
      if (photo.editedPreview) URL.revokeObjectURL(photo.editedPreview);
    });
    editCommonImplantPhotos.splice(0, editCommonImplantPhotos.length);
  };
  const editPatientFilters = () => ({
    caseNo: caseSearch?.value || ""
  });
  const renderUsageSelectOptions = (date, selectedId = "", filters = editPatientFilters()) => {
    const validSelectedId = selectedId && state.usages.some((usage) => usage.id === selectedId && (usage.date || "") === date) ? selectedId : "";
    const patients = editUsagePatientsForDate(date, filters);
    select.value = validSelectedId;
    if (patientCount) patientCount.textContent = patients.length;
    if (patientList) patientList.innerHTML = editUsagePatientListHtml(date, validSelectedId, filters);
  };
  const resetLoadedUsage = () => {
    select.value = "";
    form.style.display = "none";
    deleteButton.style.display = "none";
    preservedEditItems = [];
    renderPreservedEditNote();
    if (lockNote) lockNote.innerHTML = "";
    if (formTitle) formTitle.textContent = "사용내용 수정";
    if (editImplantSection) editImplantSection.hidden = true;
    if (editImplantLockNote) editImplantLockNote.innerHTML = "";
    editImplantRecordId = "";
    editImplantRows = [];
    clearEditCommonImplantPhotos();
    renderEditCommonImplantPhotos();
    pendingEditUsageId = "";
    if (patientList) patientList.querySelectorAll("[data-edit-usage-card]").forEach((card) => card.classList.remove("active"));
  };
  const selectedItems = () => Array.from(form.querySelectorAll("[data-use-product]:checked")).map((input) => ({
    productId: input.value,
    qty: Math.max(1, num(form.querySelector(`[data-use-qty="${input.value}"]`)?.value))
  }));
  const renderSelected = (options = {}) => {
    renderUseItemsList(selectedItems(), selectedList);
    if (options.syncImplants !== false) syncEditImplantRowsFromSelectedProducts();
  };
  const selectProduct = (productId, qty = 1, options = {}) => {
    const checkbox = form.querySelector(`[data-use-product="${productId}"]`);
    const qtyInput = form.querySelector(`[data-use-qty="${productId}"]`);
    if (checkbox) checkbox.checked = true;
    if (qtyInput) qtyInput.value = Math.max(1, num(qty));
    renderSelected(options);
  };
  const clearProducts = () => {
    form.querySelectorAll("[data-use-product]").forEach((input) => {
      input.checked = false;
      input.disabled = false;
    });
    form.querySelectorAll("[data-use-qty]").forEach((input) => {
      input.value = 1;
      input.disabled = false;
    });
  };
  const implantVendorSelectValue = (implant) => {
    if (implant.vendorId) return implant.vendorId;
    const matched = implantVendors.find((vendor) => normalizedName(vendor.name) === normalizedName(implant.vendor));
    return matched?.id || (implant.vendor ? "__custom__" : "");
  };
  const implantVendorCustomValue = (implant) => {
    const selected = implantVendorSelectValue(implant);
    return selected === "__custom__" ? (implant.vendor || "") : "";
  };
  const editImplantPhotoSrc = (photo) => implantPhotoViewSrc(photo);
  const editCommonImplantPhotoById = (id) => editCommonImplantPhotos.find((photo) => photo.id === id);
  const cloneEditCommonImplantPhoto = (photo) => ({
    id: uid(),
    file: photo.file || null,
    preview: photo.file ? URL.createObjectURL(photo.file) : (photo.preview || ""),
    url: photo.url || "",
    dataUrl: photo.dataUrl || "",
    name: photo.name || photo.file?.name || "",
    size: num(photo.size || photo.file?.size),
    contentType: photo.contentType || photo.file?.type || "image/jpeg",
    rotation: 0,
    cropped: false,
    cropRect: null,
    sourceCommonPhotoId: photo.id
  });
  const renderEditCommonImplantPhotos = () => {
    if (!editCommonImplantPhotoList) return;
    editCommonImplantPhotoList.innerHTML = editCommonImplantPhotos.map((photo, index) => {
      const src = implantPhotoViewSrc(photo);
      return `
        <div class="implant-common-photo" data-edit-common-implant-photo="${escapeHtml(photo.id)}">
          ${src ? `<img src="${escapeHtml(src)}" alt="수정 공용 임플란트 사진 ${index + 1}" data-preview-edit-common-implant-photo="${escapeHtml(photo.id)}">` : ""}
          <div class="implant-photo-actions">
            <button class="secondary" type="button" data-preview-edit-common-implant-photo="${escapeHtml(photo.id)}">확대</button>
            <button class="danger" type="button" data-remove-edit-common-implant-photo="${escapeHtml(photo.id)}" ${editImplantCanModify ? "" : "disabled"}>삭제</button>
          </div>
        </div>
      `;
    }).join("") || `<div class="empty">공용 사진을 먼저 촬영하거나 선택해 주세요.</div>`;
  };
  const addEditCommonImplantPhotos = (files = []) => {
    if (!editImplantCanModify) return;
    files.filter((file) => file.type.startsWith("image/")).forEach((file) => {
      editCommonImplantPhotos.push({
        id: uid(),
        file,
        preview: URL.createObjectURL(file),
        name: file.name || "implant.jpg",
        size: file.size,
        contentType: file.type || "image/jpeg",
        rotation: 0,
        cropped: false
      });
    });
    renderEditCommonImplantPhotos();
    renderEditImplantRows();
  };
  const renderEditImplantRows = () => {
    if (!editImplantRowsWrap) return;
    editImplantRowsWrap.innerHTML = editImplantRows.length ? editImplantRows.map((row, index) => {
      const photos = Array.isArray(row.photos) ? row.photos : [];
      const existingPhotoCount = photos.filter((photo) => photo.url && !photo.file).length;
      return `
      <div class="implant-vendor-card" data-edit-implant-row="${escapeHtml(row.id)}">
        <div class="implant-vendor-head">
          <strong>업체 ${index + 1}</strong>
          <button class="danger" type="button" data-remove-edit-implant-row="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>업체 삭제</button>
        </div>
        <div class="row two">
          <div>
            <label for="editImplantVendorSelect-${escapeHtml(row.id)}">업체명</label>
            <select id="editImplantVendorSelect-${escapeHtml(row.id)}" data-edit-implant-vendor-select="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>
              ${implantVendorOptions(row.vendorId)}
            </select>
          </div>
          <div ${row.vendorId === "__custom__" ? "" : "hidden"}>
            <label for="editImplantVendorCustom-${escapeHtml(row.id)}">직접 입력</label>
            <input id="editImplantVendorCustom-${escapeHtml(row.id)}" data-edit-implant-vendor-custom="${escapeHtml(row.id)}" value="${escapeHtml(row.customVendor || "")}" autocomplete="off" ${editImplantCanModify ? "" : "disabled"}>
          </div>
        </div>
        <label for="editImplantDescription-${escapeHtml(row.id)}">사용내용</label>
        <textarea id="editImplantDescription-${escapeHtml(row.id)}" data-edit-implant-description="${escapeHtml(row.id)}" placeholder="Plate 255-209-L&#10;Screw 22mm 3ea" ${editImplantCanModify ? "" : "disabled"}>${escapeHtml(row.description || "")}</textarea>
        <label for="editImplantPhotos-${escapeHtml(row.id)}">사진첨부/교체</label>
        <div class="implant-photo-pickers">
          <button class="secondary" type="button" data-open-edit-implant-gallery="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>파일 선택</button>
          <button type="button" data-open-edit-implant-camera="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>사진 찍기</button>
          <span class="muted">기존 사진 ${existingPhotoCount}장 유지 · 교체는 기존 사진 삭제 후 새 사진을 추가하세요.</span>
          <button class="secondary" type="button" data-use-edit-common-implant-photo="${escapeHtml(row.id)}" ${editImplantCanModify && editCommonImplantPhotos.length ? "" : "disabled"}>공용 사진 사용</button>
          <input id="editImplantGallery-${escapeHtml(row.id)}" type="file" accept="image/*" multiple data-edit-implant-photo-input="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>
          <input id="editImplantCamera-${escapeHtml(row.id)}" type="file" accept="image/*" capture="environment" data-edit-implant-camera-input="${escapeHtml(row.id)}" ${editImplantCanModify ? "" : "disabled"}>
        </div>
        ${implantPhotoStatusHtml(row)}
        <div class="implant-photo-grid">
          ${photos.map((photo, photoIndex) => {
            const src = editImplantPhotoSrc(photo);
            return src ? `
            <div class="implant-photo" data-edit-implant-photo="${escapeHtml(photo.id)}">
              <img class="${photo.cropped ? "cropped" : ""}" src="${escapeHtml(src)}" alt="임플란트 ${photo.file ? "신규" : "기존"} 사진" data-preview-edit-implant-photo="${escapeHtml(row.id)}::${escapeHtml(photo.id)}" style="${implantPhotoRotationStyle(photo)} cursor:pointer;">
              <div class="implant-photo-actions">
                <button class="secondary" type="button" data-edit-existing-implant-photo="${escapeHtml(row.id)}::${escapeHtml(photo.id)}" ${editImplantCanModify ? "" : "disabled"}>편집</button>
                <button class="secondary" type="button" data-move-edit-implant-photo-up="${escapeHtml(row.id)}::${escapeHtml(photo.id)}" ${!editImplantCanModify || photoIndex === 0 ? "disabled" : ""}>앞</button>
                <button class="secondary" type="button" data-move-edit-implant-photo-down="${escapeHtml(row.id)}::${escapeHtml(photo.id)}" ${!editImplantCanModify || photoIndex === photos.length - 1 ? "disabled" : ""}>뒤</button>
                <button class="danger" type="button" data-remove-edit-implant-photo="${escapeHtml(row.id)}::${escapeHtml(photo.id)}" ${editImplantCanModify ? "" : "disabled"}>삭제</button>
              </div>
            </div>` : "";
          }).join("")}
        </div>
      </div>`;
    }).join("") : `<div class="empty">연결된 임플란트 업체 기록이 없습니다. 필요하면 업체를 추가한 뒤 저장하세요.</div>`;
  };
  const updateEditImplantRowFromInput = (target) => {
    const rowId = target.dataset.editImplantVendorSelect || target.dataset.editImplantVendorCustom || target.dataset.editImplantDescription;
    const row = editImplantRows.find((item) => item.id === rowId);
    if (!row) return;
    if (target.matches("[data-edit-implant-vendor-select]")) {
      row.vendorId = target.value;
      if (target.value !== "__custom__") row.customVendor = "";
      renderEditImplantRows();
    } else if (target.matches("[data-edit-implant-vendor-custom]")) {
      row.customVendor = target.value;
    } else if (target.matches("[data-edit-implant-description]")) {
      row.description = target.value;
    }
  };
  const readEditImplantRows = () => Array.from(editImplantRowsWrap?.querySelectorAll("[data-edit-implant-row]") || []).map((rowElement) => {
    const rowId = rowElement.dataset.editImplantRow;
    const current = editImplantRows.find((item) => item.id === rowId) || {};
    const vendorId = rowElement.querySelector("[data-edit-implant-vendor-select]")?.value || "";
    const customVendor = rowElement.querySelector("[data-edit-implant-vendor-custom]")?.value.trim() || "";
    const description = rowElement.querySelector("[data-edit-implant-description]")?.value.trim() || "";
    const vendor = vendorId === "__custom__"
      ? customVendor
      : (implantVendorById(vendorId)?.name || current.vendor || "");
    return {
      id: rowId || uid(),
      vendorId: vendorId && vendorId !== "__custom__" ? vendorId : "",
      customVendor,
      vendor: String(vendor || "").trim(),
      description,
      photos: Array.isArray(current.photos) ? current.photos : [],
      pendingPhotoCount: num(current.pendingPhotoCount),
      photoUploadErrors: Array.isArray(current.photoUploadErrors) ? current.photoUploadErrors : [],
      autoSource: current.autoSource || "",
      autoCompanyKey: current.autoCompanyKey || "",
      autoDescription: current.autoDescription || ""
    };
  }).filter((row) => row.vendor || row.description || row.photos.length);
  const editImplantRowById = (id) => editImplantRows.find((item) => item.id === id);
  const parseEditImplantPair = (value) => {
    const [rowId, photoId] = String(value || "").split("::");
    const row = editImplantRowById(rowId);
    const photo = row?.photos?.find((item) => item.id === photoId);
    return { row, photo };
  };
  const addEditImplantPhotos = (rowId, files) => {
    const row = editImplantRowById(rowId);
    if (!row || !editImplantCanModify) return;
    const imageFiles = Array.from(files || []).filter((file) => file.type.startsWith("image/"));
    imageFiles.forEach((file) => row.photos.push({
      id: uid(),
      file,
      preview: URL.createObjectURL(file),
      rotation: 0,
      cropped: false
    }));
    renderEditImplantRows();
  };
  const mergeDuplicateEditImplantRows = () => {
    const kept = [];
    let changed = false;
    for (let index = 0; index < editImplantRows.length; index += 1) {
      const row = editImplantRows[index];
      const existing = kept.find((item) => implantVendorEntriesMatch(item, row));
      if (!existing) {
        kept.push(row);
        continue;
      }
      existing.vendorId = existing.vendorId || row.vendorId || "";
      existing.customVendor = existing.customVendor || row.customVendor || "";
      existing.vendor = existing.vendor || row.vendor || "";
      existing.autoSource = existing.autoSource || row.autoSource;
      existing.autoCompanyKey = existing.autoCompanyKey || row.autoCompanyKey || "";
      existing.description = mergeImplantDescriptionLines(existing.description, row.description);
      existing.autoDescription = mergeImplantDescriptionLines(existing.autoDescription, row.autoDescription);
      const existingPhotoIds = new Set((existing.photos || []).map((photo) => photo.id));
      (row.photos || []).forEach((photo) => {
        if (!existingPhotoIds.has(photo.id)) {
          existing.photos = existing.photos || [];
          existing.photos.push(photo);
          existingPhotoIds.add(photo.id);
        }
      });
      editImplantRows.splice(index, 1);
      index -= 1;
      changed = true;
    }
    return changed;
  };
  const syncEditImplantRowsFromSelectedProducts = () => {
    if (!editImplantCanModify) return;
    const targets = implantVendorTargetsFromUseItems(selectedItems());
    const targetKeys = new Set(targets.map((target) => target.key));
    let changed = false;
    for (let index = editImplantRows.length - 1; index >= 0; index -= 1) {
      const row = editImplantRows[index];
      if (row.autoSource === "product" && !targetKeys.has(row.autoCompanyKey) && !implantDraftHasManualContent(row)) {
        editImplantRows.splice(index, 1);
        changed = true;
      }
    }
    if (mergeDuplicateEditImplantRows()) changed = true;
    targets.forEach((target) => {
      const existing = findImplantEntryByVendorTarget(editImplantRows, target);
      if (existing) {
        if (!existing.autoCompanyKey) existing.autoCompanyKey = target.key;
        if (existing.vendorId !== target.vendorId || existing.customVendor !== target.customVendor || existing.vendor !== target.vendor) {
          existing.vendorId = target.vendorId;
          existing.customVendor = target.customVendor;
          existing.vendor = target.vendor;
          changed = true;
        }
        if (implantDraftCanAutoUpdateDescription(existing) && existing.description !== target.description) {
          existing.description = target.description;
          existing.autoDescription = target.description;
          changed = true;
        } else if (existing.autoDescription !== target.description) {
          existing.autoDescription = target.description;
        }
        return;
      }
      const reusable = editImplantRows.find((row) => !row.autoSource && !implantDraftVendorName(row) && !implantRowHasContent(row));
      if (reusable) {
        Object.assign(reusable, {
          vendorId: target.vendorId,
          customVendor: target.customVendor,
          vendor: target.vendor,
          description: target.description,
          autoDescription: target.description,
          autoSource: "product",
          autoCompanyKey: target.key
        });
        changed = true;
        return;
      }
      editImplantRows.push({
        id: uid(),
        vendorId: target.vendorId,
        customVendor: target.customVendor,
        vendor: target.vendor,
        description: target.description,
        photos: [],
        pendingPhotoCount: 0,
        photoUploadErrors: [],
        autoSource: "product",
        autoDescription: target.description,
        autoCompanyKey: target.key
      });
      changed = true;
    });
    if (targets.length && editImplantSection) editImplantSection.hidden = false;
    if (changed) renderEditImplantRows();
  };
  const markEditImplantPhotoChanged = (photo) => {
    if (photo && !photo.file && (photo.url || photo.dataUrl)) photo.needsReupload = true;
  };
  const refreshEditImplantPhotoEditor = () => {
    const { photo } = parseEditImplantPair(activeEditImplantPhotoPair);
    const image = document.getElementById("implantPhotoModalImage");
    const cropButton = document.getElementById("implantModalCrop");
    if (!photo || !image) return;
    image.src = implantPhotoViewSrc(photo);
    applyImplantModalPhotoState(image, photo);
    showImplantPhotoEditTools();
    if (cropButton) cropButton.textContent = "자르기 영역 다시잡기";
  };
  const openEditImplantPhotoEditor = async (pair) => {
    activeEditImplantPhotoPair = pair;
    const { photo } = parseEditImplantPair(pair);
    if (!photo) return;
    showImplantPhotoModal(implantPhotoViewSrc(photo));
    activeImplantCropPhoto = photo;
    activeImplantCropApply = async (changedPhoto) => {
      markEditImplantPhotoChanged(changedPhoto);
      await refreshEditedImplantPreview(changedPhoto);
      renderEditImplantRows();
      refreshEditImplantPhotoEditor();
    };
    refreshEditImplantPhotoEditor();
    await enableImplantCropFrame(photo);
  };
  const revokeEditImplantLocalPhotos = (photos) => {
    (photos || []).forEach((photo) => {
      if (photo.preview) URL.revokeObjectURL(photo.preview);
    });
  };
  const loadEditImplantsForUsage = (usage, canModify) => {
    const record = implantRecordsForUsage(usage.id)[0];
    editImplantCanModify = canModify && (!record || canModifyImplantRecord(record));
    const implantLockMessage = record && !editImplantCanModify ? implantEditLockMessage(record) : "";
    editImplantRecordId = record?.id || "";
    clearEditCommonImplantPhotos();
    editImplantRows = (Array.isArray(record?.implants) ? record.implants : []).map((implant) => ({
      id: implant.id || uid(),
      vendorId: implantVendorSelectValue(implant),
      customVendor: implantVendorCustomValue(implant),
      vendor: implant.vendor || "",
      description: implant.description || "",
      photos: Array.isArray(implant.photos) ? implant.photos : [],
      pendingPhotoCount: num(implant.pendingPhotoCount),
      photoUploadErrors: Array.isArray(implant.photoUploadErrors) ? implant.photoUploadErrors : []
    }));
    if (editImplantSection) editImplantSection.hidden = false;
    if (editImplantLockNote) {
      editImplantLockNote.innerHTML = implantLockMessage ? `<div class="edit-lock-note">${escapeHtml(implantLockMessage)} 관리자에게 요청해 주세요.</div>` : "";
    }
    if (addEditImplantRow) addEditImplantRow.disabled = !editImplantCanModify;
    if (openEditCommonImplantGallery) openEditCommonImplantGallery.disabled = !editImplantCanModify;
    if (openEditCommonImplantCamera) openEditCommonImplantCamera.disabled = !editImplantCanModify;
    renderEditCommonImplantPhotos();
    renderEditImplantRows();
  };
  const syncEditStockLimits = (usage) => {
    const originalCounts = usageProductItems(usage).reduce((map, item) => {
      map.set(item.productId, item.qty);
      return map;
    }, new Map());
    form.querySelectorAll("[data-use-product]").forEach((input) => {
      const product = productById(input.value);
      const available = isVendorManagedProduct(product) || isUnconfirmedStock(product)
        ? 999
        : num(product?.stock) + (originalCounts.get(input.value) || 0);
      const qtyInput = form.querySelector(`[data-use-qty="${input.value}"]`);
      input.disabled = false;
      if (qtyInput) {
        qtyInput.disabled = false;
        qtyInput.max = Math.max(1, available);
      }
    });
  };
  const filterOptions = () => {
    const department = useDepartment.value;
    const currentDoctor = doctorSelect.value;
    const currentSurgery = surgerySelect.value;
    const doctors = department
      ? state.doctors.filter(item => item.active !== false).sort(byName).filter((item) => departmentCode(item.name) === department)
      : [];
    doctorSelect.innerHTML = `<option value="">${department ? "원장 코드 선택" : "과를 먼저 선택하세요"}</option>` + doctors
      .map((item) => `<option value="${item.id}">${escapeHtml(item.name)}</option>`)
      .join("");
    if (doctors.some((item) => item.id === currentDoctor)) doctorSelect.value = currentDoctor;
    const surgeries = department && doctorSelect.value
      ? visibleSurgeriesFor(department, doctorSelect.value)
      : [];
    surgerySelect.innerHTML = `<option value="">${department && doctorSelect.value ? "수술 선택" : "원장 코드를 먼저 선택하세요"}</option>` + surgeries
      .map((item) => `<option value="${item.id}">${escapeHtml(item.department || inferSurgeryDepartment(item.name))} - ${escapeHtml(item.name)}${isCommonSurgery(item) ? "" : " · 전용"}</option>`)
      .join("");
    if (surgeries.some((item) => item.id === currentSurgery)) surgerySelect.value = currentSurgery;
  };
  const renderSearch = () => {
    const query = normalizedName(productSearch.value);
    if (!query) {
      productSearchResults.innerHTML = productSearchEmptyQueryHtml();
      return;
    }
    const results = state.products
      // 비급여는 방 마감에서 집계 — 수정 화면 검색에서도 제외한다(이중 차감 방지).
      .filter((item) => productCategory(item.category) !== "비급여")
      .filter((item) => normalizedName(`${item.name} ${item.company || ""} ${item.subcategory || ""} ${productCategoryLabel(item.category)}`).includes(query))
      .sort(byName)
      .slice(0, 12);
    productSearchResults.innerHTML = results.length ? results.map((item) => `
      <label class="check-card use-card">
        <input type="checkbox" value="${item.id}" data-edit-search-product="${item.id}" ${form.querySelector(`[data-use-product="${item.id}"]`)?.checked ? "checked" : ""}>
        <span>${escapeHtml(item.name)}<br><span class="muted">${escapeHtml(productCategoryLabel(item.category))}${item.company ? ` · ${escapeHtml(item.company)}` : ""}${item.subcategory ? ` · ${escapeHtml(item.subcategory)}` : ""} · ${isVendorManagedProduct(item) ? "업체관리 · 재고차감 제외" : `현재고 ${num(item.stock)}`}</span></span>
        ${qtyStepper(`data-edit-search-qty="${item.id}" aria-label="${escapeHtml(item.name)} 수정 수량"`, Math.max(1, num(form.querySelector(`[data-use-qty="${item.id}"]`)?.value) || 1), (isVendorManagedProduct(item) || isUnconfirmedStock(item)) ? 999 : Math.max(1, num(item.stock) || 999))}
      </label>
    `).join("") : `<div class="empty">검색 결과가 없습니다.</div>`;
    productSearchResults.querySelectorAll("[data-edit-search-product]").forEach((input) => {
      input.addEventListener("change", () => {
        const qty = productSearchResults.querySelector(`[data-edit-search-qty="${input.value}"]`)?.value;
        const linked = form.querySelector(`[data-use-product="${input.value}"]`);
        if (input.checked) {
          selectProduct(input.value, qty);
        } else if (linked) {
          linked.checked = false;
          renderSelected();
        }
      });
    });
    productSearchResults.querySelectorAll("[data-edit-search-qty]").forEach((input) => {
      input.addEventListener("input", () => selectProduct(input.dataset.editSearchQty, input.value));
    });
  };
  let loadedUsageSnapshot = null;
  const loadUsage = (id) => {
    pendingEditUsageId = id || "";
    const usage = state.usages.find((item) => item.id === id);
    if (usage?.source === 'ocs-paste') { render(); return; }
    loadedUsageSnapshot = usage ? JSON.parse(JSON.stringify(usage)) : null;
    if (!usage) {
      form.style.display = "none";
      deleteButton.style.display = "none";
      return;
    }
    if (dateInput.value !== (usage.date || today())) {
      dateInput.value = usage.date || today();
      renderUsageSelectOptions(dateInput.value, usage.id);
    }
    const canModify = canModifyUsageRecord(usage);
    const lockMessage = usagePastLockMessage(usage);
    form.style.display = "";
    deleteButton.style.display = canDeleteUsageRecord(usage) ? "" : "none";
    if (formTitle) formTitle.textContent = canModify ? "사용내용 수정" : "사용내용 확인";
    if (lockNote) {
      lockNote.innerHTML = canModify || !lockMessage ? "" : `<div class="edit-lock-note">${escapeHtml(lockMessage)} 관리자에게 요청해 주세요.</div>`;
    }
    form.querySelectorAll("input, select, textarea, button").forEach((element) => {
      element.disabled = !canModify;
    });
    document.getElementById("editUsageCancel").disabled = false;
    if (deleteButton) deleteButton.disabled = !canDeleteUsageRecord(usage);
    syncEditStockLimits(usage);
    document.getElementById("editUsageId").value = usage.id;
    document.getElementById("editCaseRoom").value = caseRoomText(usage);
    document.getElementById("editCaseOrder").value = caseOrderText(usage);
    document.getElementById("editUsageDate").value = usage.date || today();
    const surgery = surgeryById(usage.surgeryId);
    useDepartment.value = surgery?.department || inferSurgeryDepartment(surgery?.name || "") || departmentCode(departmentById(usage.doctorId)?.name || "");
    filterOptions();
    doctorSelect.value = usage.doctorId || "";
    filterOptions();
    surgerySelect.value = usage.surgeryId || "";
    if (editSurgeryDetail) editSurgeryDetail.value = usage.surgeryDetail || surgery?.name || "";
    if (usage.surgeryId && !surgerySelect.value) {
      const surgeryOption = surgeryById(usage.surgeryId);
      if (surgeryOption) {
        const fallbackOption = document.createElement("option");
        fallbackOption.value = surgeryOption.id;
        fallbackOption.textContent = `${surgeryOption.department || inferSurgeryDepartment(surgeryOption.name || "")} - ${surgeryOption.name}`;
        surgerySelect.appendChild(fallbackOption);
        surgerySelect.value = usage.surgeryId;
      }
    }
    clearProducts();
    preservedEditItems = [];
    usageProductItems(usage).forEach((item) => {
      if (!form.querySelector(`[data-use-product="${item.productId}"]`)) {
        preservedEditItems.push({ productId: item.productId, qty: Math.max(1, num(item.qty)) });
        return;
      }
      selectProduct(item.productId, item.qty, { syncImplants: false });
    });
    renderPreservedEditNote();
    loadEditImplantsForUsage(usage, canModify);
    renderSearch();
    renderSelected();
    if (!canModify) {
      form.querySelectorAll("input, select, textarea, button").forEach((element) => {
        element.disabled = true;
      });
      document.getElementById("editUsageCancel").disabled = false;
      if (deleteButton) deleteButton.disabled = true;
    }
    if (patientList) {
      patientList.querySelectorAll("[data-edit-usage-card]").forEach((card) => {
        card.classList.toggle("active", card.dataset.editUsageCard === usage.id);
      });
    }
  };
  dateInput.addEventListener("change", () => {
    dateInput.value = dateInput.value || today();
    renderUsageSelectOptions(dateInput.value);
    resetLoadedUsage();
  });
  [caseSearch].forEach((input) => {
    input?.addEventListener("input", () => {
      renderUsageSelectOptions(dateInput.value, select.value);
      if (patientDetails) patientDetails.open = true;
    });
  });
  patientList?.addEventListener("click", (event) => {
    const card = event.target.closest("[data-edit-usage-card]");
    if (!card) return;
    select.value = card.dataset.editUsageCard;
    loadUsage(card.dataset.editUsageCard);
    if (patientDetails) patientDetails.open = false;
  });
  select.addEventListener("change", () => loadUsage(select.value));
  useDepartment.addEventListener("change", filterOptions);
  form.querySelectorAll("[data-use-product], [data-use-qty]").forEach((input) => {
    input.addEventListener("change", () => {
      renderSelected();
      renderSearch();
    });
    input.addEventListener("input", () => {
      renderSelected();
      renderSearch();
    });
  });
  productSearch.addEventListener("input", renderSearch);
  openEditCommonImplantGallery?.addEventListener("click", () => {
    if (editImplantCanModify) editCommonImplantGallery?.click();
  });
  openEditCommonImplantCamera?.addEventListener("click", () => {
    if (editImplantCanModify) editCommonImplantCamera?.click();
  });
  [editCommonImplantGallery, editCommonImplantCamera].forEach((input) => {
    input?.addEventListener("change", () => {
      addEditCommonImplantPhotos(Array.from(input.files || []));
      input.value = "";
    });
  });
  editCommonImplantPhotoList?.addEventListener("click", (event) => {
    const preview = event.target.closest("[data-preview-edit-common-implant-photo]");
    if (preview) {
      const photo = editCommonImplantPhotoById(preview.dataset.previewEditCommonImplantPhoto);
      if (photo) {
        activeEditImplantPhotoPair = "";
        const image = document.getElementById("implantPhotoModalImage");
        hideImplantPhotoEditTools();
        if (image) image.style.transform = "";
        showImplantPhotoModal(implantPhotoViewSrc(photo));
      }
      return;
    }
    const remove = event.target.closest("[data-remove-edit-common-implant-photo]");
    if (remove && editImplantCanModify) {
      const index = editCommonImplantPhotos.findIndex((photo) => photo.id === remove.dataset.removeEditCommonImplantPhoto);
      if (index >= 0) {
        if (editCommonImplantPhotos[index].preview) URL.revokeObjectURL(editCommonImplantPhotos[index].preview);
        if (editCommonImplantPhotos[index].editedPreview) URL.revokeObjectURL(editCommonImplantPhotos[index].editedPreview);
        editCommonImplantPhotos.splice(index, 1);
        renderEditCommonImplantPhotos();
        renderEditImplantRows();
      }
    }
  });
  editImplantRowsWrap?.addEventListener("input", (event) => updateEditImplantRowFromInput(event.target));
  editImplantRowsWrap?.addEventListener("change", (event) => {
    const target = event.target;
    updateEditImplantRowFromInput(target);
    if (target.matches("[data-edit-implant-photo-input], [data-edit-implant-camera-input]")) {
      addEditImplantPhotos(target.dataset.editImplantPhotoInput || target.dataset.editImplantCameraInput, target.files);
      target.value = "";
    }
  });
  editImplantRowsWrap?.addEventListener("click", async (event) => {
    const galleryButton = event.target.closest("[data-open-edit-implant-gallery]");
    if (galleryButton) {
      editImplantRowsWrap.querySelector(`[data-edit-implant-photo-input="${galleryButton.dataset.openEditImplantGallery}"]`)?.click();
      return;
    }
    const cameraButton = event.target.closest("[data-open-edit-implant-camera]");
    if (cameraButton) {
      editImplantRowsWrap.querySelector(`[data-edit-implant-camera-input="${cameraButton.dataset.openEditImplantCamera}"]`)?.click();
      return;
    }
    const useCommon = event.target.closest("[data-use-edit-common-implant-photo]");
    if (useCommon && editImplantCanModify) {
      const row = editImplantRowById(useCommon.dataset.useEditCommonImplantPhoto);
      if (!row || !editCommonImplantPhotos.length) return;
      const addedPhotos = editCommonImplantPhotos.map(cloneEditCommonImplantPhoto);
      row.photos = row.photos || [];
      row.photos.push(...addedPhotos);
      renderEditImplantRows();
      if (addedPhotos.length === 1) {
        await openEditImplantPhotoEditor(`${row.id}::${addedPhotos[0].id}`);
      }
      return;
    }
    const editPhotoButton = event.target.closest("[data-edit-existing-implant-photo]");
    const editPhotoImage = event.target.closest("img[data-preview-edit-implant-photo]");
    if ((editPhotoButton || editPhotoImage) && editImplantCanModify) {
      event.preventDefault();
      event.stopPropagation();
      await openEditImplantPhotoEditor(editPhotoButton?.dataset.editExistingImplantPhoto || editPhotoImage?.dataset.previewEditImplantPhoto);
      return;
    }
    const previewButton = event.target.closest("button[data-preview-edit-implant-photo]");
    if (previewButton) {
      event.preventDefault();
      event.stopPropagation();
      const pair = previewButton.dataset.previewEditImplantPhoto;
      const { photo } = parseEditImplantPair(pair);
      const src = photo ? editImplantPhotoSrc(photo) : "";
      if (src) {
        showImplantPhotoModal(src);
        document.getElementById("implantPhotoModalImage")?.classList.toggle("cropped", Boolean(photo?.cropped));
      }
      return;
    }
    const rotateButton = event.target.closest("[data-rotate-edit-implant-photo]");
    if (rotateButton && editImplantCanModify) {
      event.preventDefault();
      event.stopPropagation();
      const { photo } = parseEditImplantPair(rotateButton.dataset.rotateEditImplantPhoto);
      if (photo) {
        photo.rotation = ((photo.rotation || 0) + 90) % 360;
        clearEditedImplantPreview(photo);
        markEditImplantPhotoChanged(photo);
        renderEditImplantRows();
      }
      return;
    }
    const removePhoto = event.target.closest("[data-remove-edit-implant-photo]");
    if (removePhoto && editImplantCanModify) {
      event.preventDefault();
      event.stopPropagation();
      const { row, photo } = parseEditImplantPair(removePhoto.dataset.removeEditImplantPhoto);
      if (row && photo) {
        if (photo.preview) URL.revokeObjectURL(photo.preview);
        row.photos = row.photos.filter((item) => item.id !== photo.id);
        renderEditImplantRows();
      }
      return;
    }
    const moveUp = event.target.closest("[data-move-edit-implant-photo-up]");
    const moveDown = event.target.closest("[data-move-edit-implant-photo-down]");
    if ((moveUp || moveDown) && editImplantCanModify) {
      event.preventDefault();
      event.stopPropagation();
      const pair = moveUp?.dataset.moveEditImplantPhotoUp || moveDown?.dataset.moveEditImplantPhotoDown;
      const { row, photo } = parseEditImplantPair(pair);
      if (!row || !photo) return;
      const index = row.photos.findIndex((item) => item.id === photo.id);
      const nextIndex = moveUp ? index - 1 : index + 1;
      if (nextIndex < 0 || nextIndex >= row.photos.length) return;
      row.photos.splice(index, 1);
      row.photos.splice(nextIndex, 0, photo);
      renderEditImplantRows();
      return;
    }
    const removeButton = event.target.closest("[data-remove-edit-implant-row]");
    if (!removeButton || !editImplantCanModify) return;
    const removing = editImplantRows.find((row) => row.id === removeButton.dataset.removeEditImplantRow);
    revokeEditImplantLocalPhotos(removing?.photos);
    editImplantRows = editImplantRows.filter((row) => row.id !== removeButton.dataset.removeEditImplantRow);
    renderEditImplantRows();
  });
  addEditImplantRow?.addEventListener("click", () => {
    if (!editImplantCanModify) return;
    editImplantRows.push({ id: uid(), vendorId: "", customVendor: "", vendor: "", description: "", photos: [] });
    renderEditImplantRows();
  });
  document.getElementById("closeImplantPhotoModal")?.addEventListener("click", hideImplantPhotoModal);
  document.getElementById("implantPhotoModal")?.addEventListener("click", (event) => {
    if (event.target.id === "implantPhotoModal") hideImplantPhotoModal();
  });
  document.getElementById("implantModalRotate")?.addEventListener("click", async () => {
    const { photo } = parseEditImplantPair(activeEditImplantPhotoPair);
    if (!photo && !activeImplantCropPhoto) return;
    const targetPhoto = photo || activeImplantCropPhoto;
    targetPhoto.rotation = ((targetPhoto.rotation || 0) + 90) % 360;
    clearEditedImplantPreview(targetPhoto);
    markEditImplantPhotoChanged(targetPhoto);
    renderEditImplantRows();
    refreshEditImplantPhotoEditor();
    await enableImplantCropFrame(targetPhoto);
  });
  document.getElementById("implantModalCrop")?.addEventListener("click", async () => {
    const { frame } = implantCropElements();
    if (frame && !frame.hidden && activeImplantCropPhoto) {
      activeImplantCropPhoto.cropRect = null;
      positionImplantCropFrame(activeImplantCropPhoto);
    } else if (activeImplantCropPhoto) {
      await enableImplantCropFrame(activeImplantCropPhoto);
    }
  });
  document.getElementById("implantModalDone")?.addEventListener("click", async () => {
    const { frame } = implantCropElements();
    if (activeImplantCropPhoto && frame && !frame.hidden) await applyActiveImplantCrop();
    activeEditImplantPhotoPair = "";
    hideImplantPhotoModal();
  });
  document.getElementById("editUsageCancel").addEventListener("click", resetLoadedUsage);
  deleteButton.addEventListener("click", async () => {
    const usageId = document.getElementById("editUsageId").value;
    if (!usageId) return;
    const deleted = await deleteUsageRecord(usageId, {
      onSuccess: resetLoadedUsage
    });
    if (!deleted) return;
    renderUsageSelectOptions(dateInput.value || today());
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = event.submitter || event.currentTarget.querySelector("button[type='submit']");
    const id = document.getElementById("editUsageId").value;
    const usage = loadedUsageSnapshot?.id === id ? loadedUsageSnapshot : null;
    if (!usage) return;
    if (!canModifyUsageRecord(usage)) {
      alert(usagePastLockMessage(usage) || "사용내역 수정 권한이 없습니다.");
      return;
    }
    const newItems = selectedItems();
    const newProductIds = newItems.flatMap((item) => Array.from({ length: item.qty }, () => item.productId));
    // 피커에 없어 보존된 항목(레거시 비급여 등)은 원래 수량 그대로 기록에 합친다.
    const preservedProductIds = preservedEditItems.flatMap((item) => Array.from({ length: item.qty }, () => item.productId));
    const editCaseRoom = document.getElementById("editCaseRoom").value.trim();
    const editCaseOrder = document.getElementById("editCaseOrder").value.trim();
    const editCaseMessage = caseNumberValidationMessage(editCaseRoom, editCaseOrder);
    if (editCaseMessage) {
      alert(editCaseMessage);
      document.getElementById(editCaseRoom ? "editCaseOrder" : "editCaseRoom").focus();
      return;
    }
    if (!doctorSelect.value || !(editSurgeryDetail?.value?.trim() || surgerySelect.value)) {
      alert("케이스 번호, 원장 코드, 상세 수술명을 모두 입력해 주세요.");
      return;
    }
    // 생성 저장과 동일하게, 같은 날 같은 케이스 번호의 다른 기록이 있으면 확인을 받는다.
    const editDateValue = document.getElementById("editUsageDate").value;
    const editCaseKey = `${editCaseRoom}-${editCaseOrder}`;
    const duplicateCase = state.usages.find((item) =>
      item.id !== usage.id && (item.date || "") === editDateValue && caseLabel(item) === editCaseKey);
    if (duplicateCase && !confirm(`${editDateValue}에 같은 케이스 번호(${editCaseKey}) 기록이 이미 있습니다.\n그래도 저장할까요?`)) {
      return;
    }
    if (!newProductIds.length && !preservedProductIds.length) {
      alert("제품을 하나 이상 선택해 주세요.");
      return;
    }
    if (editImplantCanModify) {
      syncEditImplantRowsFromSelectedProducts();
      mergeDuplicateEditImplantRows();
    }
    const nextImplants = readEditImplantRows();
    const incompleteImplant = nextImplants.find((implant) => !implant.vendor || (!implant.description && !(implant.photos || []).length));
    if (incompleteImplant) {
      alert("임플란트 장부가 작성되지 않았습니다. 업체명과 사용내용 또는 사진을 확인해 주세요.");
      return;
    }
    setButtonBusy(submitButton, true, "저장 중...");
    const hasLandingReceipt = state.receipts.some(receipt => receipt.type === "landing" && receipt.usageId === usage.id);
    if (hasLandingReceipt && !confirm("이미 랜딩 입고 확인된 사용내역입니다. 입고내역은 보존됩니다. 그래도 수정할까요?")) {
      setButtonBusy(submitButton, false);
      return;
    }
    const next = {
      ...usage,
      caseRoom: editCaseRoom,
      caseOrder: editCaseOrder,
      doctorId: doctorSelect.value,
      surgeryId: surgerySelect.value,
      surgeryDetail: editSurgeryDetail?.value?.trim() || surgeryById(surgerySelect.value)?.name || "",
      productIds: [...newProductIds, ...preservedProductIds],
      date: document.getElementById("editUsageDate").value,
      updatedAt: new Date().toISOString()
    };
    if (next.surgeryDetail !== usage.surgeryDetail || next.doctorId !== usage.doctorId) {
      const matches = effectivePrescriptionPatterns().filter(p => p.doctorCode === departmentById(next.doctorId)?.name && normalizedPrescriptionCatalogName(p.surgery) === normalizedPrescriptionCatalogName(next.surgeryDetail));
      next.surgerySelection = matches.length === 1 ? window.ORSurgerySelection.metadata(matches[0]) : null;
      next.prescriptionPatternId = matches.length === 1 ? matches[0].id : '';
    }
    const editSaved = await saveState("수정 완료", {
      requireTransaction: true,
      preserveFormOnFailure: true,
      apply: (target, remote) => {
        const latest = (remote.usages || []).find(item => item.id === usage.id);
        const canonical = value => JSON.stringify(value, (_key, item) => item && !Array.isArray(item) && typeof item === 'object' ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
        if (!latest || canonical(latest) !== canonical(usage)) throw new Error('다른 사용자가 이 기록을 변경하거나 삭제했습니다. 입력은 화면에 보존했습니다. 최신 기록을 다시 불러와 비교해 주세요.');
        const oldCounts = new Map(), newCounts = new Map();
        (latest.productIds || []).forEach(id => oldCounts.set(id, (oldCounts.get(id) || 0) + 1));
        next.productIds.forEach(id => newCounts.set(id, (newCounts.get(id) || 0) + 1));
        for (const [id, qty] of newCounts) {
          const product = target.products.find(p => p.id === id);
          const increase = qty - (oldCounts.get(id) || 0);
          if (increase > 0 && (!product || product.active === false)) throw new Error('추가한 제품이 삭제되었습니다. 제품 목록을 다시 확인해 주세요.');
          if (increase > 0 && !isVendorManagedProduct(product) && !isUnconfirmedStock(product) && num(product.stock) < increase) throw new Error('최신 재고가 부족합니다. 입력은 보존했습니다. 재고를 다시 확인해 주세요.');
        }
        target.usages = target.usages.map(item => item.id === usage.id ? next : item);
      },
      savingMessage: "수정 저장 중입니다...",
      doneMessage: editImplantCanModify && countEditImplantPhotosToUpload(nextImplants) ? "수정 저장 완료 · 사진 업로드 준비" : "수정 저장 완료"
    });
    if (!editSaved) { editEntryDirty = true; setButtonBusy(submitButton, false); return; }
    editEntryDirty = false;
    currentView = "dashboard";
    pendingEditUsageId = "";
    if (editImplantCanModify) {
      try {
        let photoUploadFailed = 0;
        const editImplantResult = await saveImplantRecordFromEdit(next, editImplantRecordId, nextImplants, {
          onPhotoProgress: ({ done, total, failed }) => {
            photoUploadFailed = failed;
            const failText = failed ? ` · 실패 ${failed}장` : "";
            showSaveToast(`사진 업로드 중 ${done}/${total}${failText}`, failed ? "error" : "saving", { hold: done < total, duration: done >= total ? 1800 : undefined });
          }
        });
        saveDoneToast(photoUploadFailed ? "수정 완료 · 사진은 앱에 보관됨" : (countEditImplantPhotosToUpload(nextImplants) ? "수정과 사진 저장 완료" : "수정 저장 완료"));
        const skippedNames = editImplantResult?.skippedPhotoNames || [];
        if (skippedNames.length) {
          alert(`사진 ${skippedNames.length}장은 이미지로 읽을 수 없어 제외하고 저장했습니다.\n(${skippedNames.join(", ")})\n아이폰 HEIC 등 지원하지 않는 형식이면 JPEG로 변환해 다시 첨부해 주세요.`);
        }
      } catch (error) {
        saveErrorToast(`임플란트 사진 저장 실패: ${error.message}`);
        alert(`사용내역은 저장됐지만 임플란트 기록 수정에 실패했습니다: ${error.message}`);
      }
    }
    setButtonBusy(submitButton, false);
    render();
  });
  filterOptions();
  renderSearch();
  if (pendingEditUsageId) {
    const pendingUsage = state.usages.find((usage) => usage.id === pendingEditUsageId);
    if (pendingUsage) {
      dateInput.value = pendingUsage.date || today();
      renderUsageSelectOptions(dateInput.value, pendingEditUsageId);
      loadUsage(pendingEditUsageId);
    }
  }
};

let activeImplantCropPhoto = null;
let activeImplantCropApply = null;
let implantCropPointerState = null;
let modalScrollLockY = null;

const lockModalPageScroll = () => {
  if (modalScrollLockY !== null) return;
  modalScrollLockY = window.scrollY || document.documentElement.scrollTop || 0;
  document.body.classList.add("modal-scroll-locked");
  document.body.style.top = `-${modalScrollLockY}px`;
};

const unlockModalPageScroll = () => {
  if (modalScrollLockY === null) return;
  const scrollY = modalScrollLockY;
  modalScrollLockY = null;
  document.body.classList.remove("modal-scroll-locked");
  document.body.style.top = "";
  window.scrollTo(0, scrollY);
};

const implantCropElements = () => ({
  stage: document.getElementById("implantCropStage"),
  image: document.getElementById("implantPhotoModalImage"),
  frame: document.getElementById("implantCropFrame"),
  cropButton: document.getElementById("implantModalCrop")
});
const applyImplantModalPhotoState = (image, photo) => {
  if (!image) return;
  const rotation = num(photo?.rotation);
  const rotated = Math.abs(rotation % 180) === 90;
  const stage = image.closest(".implant-crop-stage");
  image.style.transform = rotation ? `rotate(${rotation}deg)` : "";
  image.classList.toggle("rotated", rotated);
  image.classList.toggle("cropped", Boolean(photo?.cropped));
  if (stage) stage.classList.toggle("rotated", rotated);
};
const implantPhotoNodes = (id) => Array.from(document.querySelectorAll(`[id="${id}"]`));
const hideImplantPhotoEditTools = () => {
  implantPhotoNodes("implantPhotoEditTools").forEach((tools) => {
    tools.hidden = true;
    tools.style.display = "none";
  });
};
const showImplantPhotoEditTools = () => {
  hideImplantPhotoEditTools();
  const tools = document.getElementById("implantPhotoEditTools");
  if (tools) {
    tools.hidden = false;
    tools.style.display = "";
  }
};
const resetImplantPhotoFrames = () => {
  implantPhotoNodes("implantCropFrame").forEach((frame) => {
    frame.hidden = true;
    frame.style.display = "";
  });
};
const implantImageBoundsInStage = () => {
  const { stage, image } = implantCropElements();
  if (!stage || !image) return null;
  const stageRect = stage.getBoundingClientRect();
  const imageRect = image.getBoundingClientRect();
  return {
    left: imageRect.left - stageRect.left,
    top: imageRect.top - stageRect.top,
    width: imageRect.width,
    height: imageRect.height
  };
};
const setImplantCropButtonText = (text) => {
  const button = document.getElementById("implantModalCrop");
  if (button) button.textContent = text;
};
const positionImplantCropFrame = (photo) => {
  const { frame } = implantCropElements();
  const bounds = implantImageBoundsInStage();
  if (!frame || !bounds || !bounds.width || !bounds.height) return;
  const rect = normalizeImplantCropRect(photo?.cropRect || defaultImplantCropRect());
  frame.style.left = `${bounds.left + rect.x * bounds.width}px`;
  frame.style.top = `${bounds.top + rect.y * bounds.height}px`;
  frame.style.width = `${rect.width * bounds.width}px`;
  frame.style.height = `${rect.height * bounds.height}px`;
};
const bindImplantCropFrame = () => {
  const { frame } = implantCropElements();
  if (!frame || frame.dataset.cropBound) return;
  frame.dataset.cropBound = "1";
  frame.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    event.stopPropagation();
    const bounds = implantImageBoundsInStage();
    if (!bounds) return;
    const frameRect = frame.getBoundingClientRect();
    const stageRect = document.getElementById("implantCropStage").getBoundingClientRect();
    implantCropPointerState = {
      handle: event.target?.dataset?.cropHandle || "move",
      startX: event.clientX,
      startY: event.clientY,
      left: frameRect.left - stageRect.left,
      top: frameRect.top - stageRect.top,
      width: frameRect.width,
      height: frameRect.height,
      bounds
    };
    frame.setPointerCapture(event.pointerId);
  });
  frame.addEventListener("pointermove", (event) => {
    if (!implantCropPointerState) return;
    event.preventDefault();
    event.stopPropagation();
    const state = implantCropPointerState;
    const dx = event.clientX - state.startX;
    const dy = event.clientY - state.startY;
    const minSize = 42;
    const maxRight = state.bounds.left + state.bounds.width;
    const maxBottom = state.bounds.top + state.bounds.height;
    let left = state.left;
    let top = state.top;
    let width = state.width;
    let height = state.height;
    if (state.handle === "move") {
      left = implantClamp(state.left + dx, state.bounds.left, maxRight - width);
      top = implantClamp(state.top + dy, state.bounds.top, maxBottom - height);
    } else {
      const right = state.left + state.width;
      const bottom = state.top + state.height;
      if (state.handle.includes("w")) {
        left = implantClamp(state.left + dx, state.bounds.left, right - minSize);
        width = right - left;
      }
      if (state.handle.includes("e")) {
        width = implantClamp(state.width + dx, minSize, maxRight - left);
      }
      if (state.handle.includes("n")) {
        top = implantClamp(state.top + dy, state.bounds.top, bottom - minSize);
        height = bottom - top;
      }
      if (state.handle.includes("s")) {
        height = implantClamp(state.height + dy, minSize, maxBottom - top);
      }
    }
    frame.style.left = `${left}px`;
    frame.style.top = `${top}px`;
    frame.style.width = `${width}px`;
    frame.style.height = `${height}px`;
  });
  frame.addEventListener("pointerup", (event) => {
    event.preventDefault();
    event.stopPropagation();
    implantCropPointerState = null;
  });
  frame.addEventListener("pointercancel", (event) => {
    event.preventDefault();
    event.stopPropagation();
    implantCropPointerState = null;
  });
};
const enableImplantCropFrame = async (photo) => {
  const { image, frame } = implantCropElements();
  if (!photo || !image || !frame) return;
  activeImplantCropPhoto = photo;
  bindImplantCropFrame();
  frame.hidden = false;
  applyImplantModalPhotoState(image, photo);
  setImplantCropButtonText("자르기 영역 다시잡기");
  try {
    if (image.decode) await image.decode();
  } catch (_) {}
  requestAnimationFrame(() => positionImplantCropFrame(photo));
  setTimeout(() => positionImplantCropFrame(photo), 120);
};
const currentImplantCropRect = () => {
  const { frame } = implantCropElements();
  const bounds = implantImageBoundsInStage();
  if (!frame || !bounds || frame.hidden || !bounds.width || !bounds.height) return defaultImplantCropRect();
  const left = implantCropNumber(frame.style.left);
  const top = implantCropNumber(frame.style.top);
  const width = implantCropNumber(frame.style.width);
  const height = implantCropNumber(frame.style.height);
  if (!width || !height) return defaultImplantCropRect();
  return normalizeImplantCropRect({
    x: (left - bounds.left) / bounds.width,
    y: (top - bounds.top) / bounds.height,
    width: width / bounds.width,
    height: height / bounds.height
  });
};
const applyActiveImplantCrop = async () => {
  if (!activeImplantCropPhoto) return;
  try {
    const rect = currentImplantCropRect();
    if (rect) {
      activeImplantCropPhoto.cropped = true;
      activeImplantCropPhoto.cropRect = rect;
    }
    if (typeof activeImplantCropApply === "function") await activeImplantCropApply(activeImplantCropPhoto);
    const { frame } = implantCropElements();
    if (frame) frame.hidden = true;
    const { image } = implantCropElements();
    if (image) {
      image.src = implantPhotoViewSrc(activeImplantCropPhoto);
      applyImplantModalPhotoState(image, activeImplantCropPhoto);
    }
    saveDoneToast("자르기 적용 완료");
    setImplantCropButtonText("자르기 수정");
  } catch (error) {
    console.error(error);
    saveErrorToast(`자르기 적용 실패: ${error.message}`);
    alert(`자르기 적용에 실패했습니다: ${error.message}`);
  }
};
const openImplantCropEditor = async (photo, onApply) => {
  if (!photo) return;
  showImplantPhotoModal(implantPhotoViewSrc(photo));
  activeImplantCropPhoto = photo;
  activeImplantCropApply = onApply;
  const { image } = implantCropElements();
  showImplantPhotoEditTools();
  if (image) {
    applyImplantModalPhotoState(image, photo);
  }
  await enableImplantCropFrame(photo);
};

const showImplantPhotoModal = (url) => {
  const modal = document.getElementById("implantPhotoModal");
  const image = document.getElementById("implantPhotoModalImage");
  const frame = document.getElementById("implantCropFrame");
  if (!modal || !image || !url) return;
  image.src = url;
  image.style.transform = "";
  image.classList.remove("cropped", "rotated");
  image.closest(".implant-crop-stage")?.classList.remove("rotated");
  hideImplantPhotoEditTools();
  resetImplantPhotoFrames();
  if (frame) frame.hidden = true;
  activeImplantCropPhoto = null;
  activeImplantCropApply = null;
  implantCropPointerState = null;
  setImplantCropButtonText("자르기");
  lockModalPageScroll();
  modal.hidden = false;
};

const hideImplantPhotoModal = () => {
  const modal = document.getElementById("implantPhotoModal");
  const image = document.getElementById("implantPhotoModalImage");
  const frame = document.getElementById("implantCropFrame");
  if (image) image.removeAttribute("src");
  if (image) image.style.transform = "";
  if (image) image.classList.remove("cropped", "rotated");
  if (image) image.closest(".implant-crop-stage")?.classList.remove("rotated");
  hideImplantPhotoEditTools();
  resetImplantPhotoFrames();
  if (frame) frame.hidden = true;
  activeImplantCropPhoto = null;
  activeImplantCropApply = null;
  implantCropPointerState = null;
  if (modal) modal.hidden = true;
  unlockModalPageScroll();
};

const loadImageFromFile = (file) => new Promise((resolve, reject) => {
  const image = new Image();
  const objectUrl = URL.createObjectURL(file);
  image.onload = () => resolve(image);
  // Event 객체 대신 명확한 Error로 거부해 "undefined" 오류 메시지를 막는다.
  image.onerror = () => {
    URL.revokeObjectURL(objectUrl);
    reject(new Error(`사진(${file?.name || "이름 없음"})을 이미지로 읽지 못했습니다. 지원하지 않는 형식(HEIC 등)이거나 손상된 파일일 수 있습니다.`));
  };
  image.src = objectUrl;
});

const loadImageFromUrl = (url) => getImplantsModule().loadImageFromUrl(url);

const loadImageFromImplantPhoto = (photo) => photo.file
  ? loadImageFromFile(photo.file)
  : loadImageFromUrl(photo.preview || photo.url || photo.dataUrl || photo.editedPreview || "");

const implantCropNumber = (value, fallback = 0) => getImplantsModule().implantCropNumber(value, fallback);
const implantClamp = (value, min, max) => getImplantsModule().implantClamp(value, min, max);
const normalizeImplantCropRect = (rect) => getImplantsModule().normalizeImplantCropRect(rect);
const defaultImplantCropRect = () => getImplantsModule().defaultImplantCropRect();
const implantSourceRect = (photo, image) => getImplantsModule().implantSourceRect(photo, image);

const renderImplantPhotoBlob = async (photo, maxSide = 2400, quality = 0.9) => {
  const image = await loadImageFromImplantPhoto(photo);
  const source = implantSourceRect(photo, image);
  const sourceX = source.x;
  const sourceY = source.y;
  const sourceWidth = source.width;
  const sourceHeight = source.height;
  const scale = Math.min(1, maxSide / Math.max(sourceWidth, sourceHeight));
  const baseWidth = Math.max(1, Math.round(sourceWidth * scale));
  const baseHeight = Math.max(1, Math.round(sourceHeight * scale));
  const rotated = Math.abs((photo.rotation || 0) % 180) === 90;
  const canvas = document.createElement("canvas");
  canvas.width = rotated ? baseHeight : baseWidth;
  canvas.height = rotated ? baseWidth : baseHeight;
  const ctx = canvas.getContext("2d");
  ctx.save();
  ctx.translate(canvas.width / 2, canvas.height / 2);
  ctx.rotate(((photo.rotation || 0) * Math.PI) / 180);
  ctx.drawImage(image, sourceX, sourceY, sourceWidth, sourceHeight, -baseWidth / 2, -baseHeight / 2, baseWidth, baseHeight);
  ctx.restore();
  if ((photo.file || image.dataset.objectUrl) && image.src) URL.revokeObjectURL(image.src);
  return new Promise((resolve) => canvas.toBlob((blob) => resolve(blob), "image/jpeg", quality));
};

const compressImplantImage = (photo) => renderImplantPhotoBlob(photo, 2400, 0.9);
const blobToDataUrl = (blob) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result || "");
  reader.onerror = reject;
  reader.readAsDataURL(blob);
});
const promiseWithTimeout = (promise, timeoutMs, message) => getImplantsModule().promiseWithTimeout(promise, timeoutMs, message);
const implantPhotoFallbackPayload = async (photo, errorMessage = "") => {
  const blob = await renderImplantPhotoBlob(photo, 1200, 0.82);
  return {
    id: photo.id || uid(),
    url: photo.url || "",
    path: photo.path || "",
    dataUrl: await blobToDataUrl(blob),
    name: photo.file?.name || photo.name || "implant.jpg",
    size: blob.size,
    contentType: "image/jpeg",
    rotation: photo.rotation || 0,
    cropped: Boolean(photo.cropped),
    cropRect: photo.cropped && photo.cropRect ? normalizeImplantCropRect(photo.cropRect) : null,
    sourceCommonPhotoId: photo.sourceCommonPhotoId || "",
    uploadedAt: new Date().toISOString(),
    needsReupload: true,
    storageUploadFailed: true,
    storageUploadError: errorMessage
  };
};

const refreshEditedImplantPreview = async (photo) => {
  if (!photo) return;
  if (photo.editedPreview) URL.revokeObjectURL(photo.editedPreview);
  const blob = await renderImplantPhotoBlob(photo, 1200, 0.86);
  photo.editedPreview = URL.createObjectURL(blob);
  photo.needsReupload = true;
};
const clearEditedImplantPreview = (photo) => {
  if (!photo?.editedPreview) return;
  URL.revokeObjectURL(photo.editedPreview);
  delete photo.editedPreview;
};

const initialImplantPhotoPayload = async (photo, cache = null) => {
  if (photo.url || photo.dataUrl) return cleanImplantPhotoPayload(photo);
  if (photo.file || photo.preview || photo.editedPreview) {
    return cachedImplantPhotoPayload(photo, cache, () => implantPhotoFallbackPayload(photo, "Storage upload pending"));
  }
  return cleanImplantPhotoPayload(photo);
};

const uploadImplantPhoto = async (recordId, implantId, photo, surgeryDate) => {
  if (!storageRef || !uploadBytes || !getDownloadURL) throw new Error("Firebase Storage가 준비되지 않았습니다.");
  const blob = await promiseWithTimeout(compressImplantImage(photo), 12000, "사진 처리 시간이 초과되었습니다.");
  const safeName = String(photo.file?.name || photo.name || "implant.jpg").replace(/[^a-zA-Z0-9._-]/g, "_");
  const path = `implant-records/${surgeryDate || today()}/${recordId}/${implantId}/${photo.id}-${safeName}.jpg`;
  const allCandidates = [preferredImplantStorageBucket, storage, storageFallback].filter(Boolean);
  const candidates = allCandidates.filter((bucket, index) => allCandidates.indexOf(bucket) === index);
  let lastError;
  for (const bucket of candidates) {
    try {
      const refPath = storageRef(bucket, path);
      await promiseWithTimeout(uploadBytes(refPath, blob, { contentType: "image/jpeg" }), 12000, "사진 업로드 시간이 초과되었습니다.");
      const url = await promiseWithTimeout(getDownloadURL(refPath), 6000, "사진 주소 확인 시간이 초과되었습니다.");
      preferredImplantStorageBucket = bucket;
      return {
        id: photo.id,
        url,
        path,
        name: photo.file?.name || photo.name || "",
        size: blob.size,
        contentType: "image/jpeg",
        rotation: photo.rotation || 0,
        cropped: Boolean(photo.cropped),
        cropRect: photo.cropped && photo.cropRect ? normalizeImplantCropRect(photo.cropRect) : null,
        sourceCommonPhotoId: photo.sourceCommonPhotoId || "",
        uploadedAt: new Date().toISOString()
      };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError || new Error("사진 업로드에 실패했습니다.");
};

const implantRecordBasePayload = (usage) => {
  const surgery = surgeryById(usage.surgeryId);
  const doctor = departmentById(usage.doctorId);
  return {
    usageId: usage.id,
    surgeryDate: usage.date || today(),
    surgeryTime: usage.surgeryTime || "",
    caseRoom: caseRoomText(usage),
    caseOrder: caseOrderText(usage),
    department: surgery?.department || inferSurgeryDepartment(surgery?.name || "") || departmentCode(doctor?.name || ""),
    doctorId: usage.doctorId || "",
    surgeonCode: doctor?.name || "",
    surgeryId: usage.surgeryId || "",
    surgeryName: surgery?.name || ""
  };
};

const cleanImplantPhotoPayload = (photo) => getImplantsModule().cleanImplantPhotoPayload(photo);
const implantPhotoCacheKey = (photo = {}) => getImplantsModule().implantPhotoCacheKey(photo);
const cloneImplantPhotoPayload = (payload = {}, photo = {}) => getImplantsModule().cloneImplantPhotoPayload(payload, photo);
const cachedImplantPhotoPayload = (photo, cache, buildPayload) => getImplantsModule().cachedImplantPhotoPayload(photo, cache, buildPayload);
const editImplantPhotoNeedsUpload = (photo = {}) => Boolean(photo.file || photo.editedPreview);
const countEditImplantPhotosToUpload = (implants = []) => implants.reduce((sum, implant) => (
  sum + (implant.photos || []).filter(editImplantPhotoNeedsUpload).length
), 0);
const notifyImplantPhotoUpload = (onProgress, done, total, failed = 0) => getImplantsModule().notifyImplantPhotoUpload(onProgress, done, total, failed);

const saveImplantRecordFromEdit = async (usage, recordId, implants, options = {}) => {
  if (!recordId && !implants.length) return;
  const nextRecordId = recordId || uid();
  const existing = recordId ? implantRecords.find((record) => sameId(record.id, recordId)) : null;
  if (existing && !canModifyImplantRecord(existing)) {
    throw new Error("임플란트 기록 수정 권한이 없습니다.");
  }
  const surgeryDate = usage.date || today();
  const dateChanged = Boolean(existing && implantRecordDate(existing) && implantRecordDate(existing) !== surgeryDate);
  const patientNoState = dateChanged
    ? {
      patientNo: "",
      patientNoAssignedAt: null,
      patientNoManuallyEditedAt: null,
      closedAt: null,
      editUnlocked: false,
      patientNoClearedAt: new Date().toISOString(),
      patientNoClearReason: "usageDateChanged"
    }
    : (existing?.patientNo ? { patientNo: existing.patientNo } : { patientNo: "" });
  const cleanImplants = [];
  const initialPhotoCache = new Map();
  const skippedPhotoNames = [];
  for (const implant of implants) {
    const initialPhotos = [];
    for (const photo of implant.photos || []) {
      try {
        initialPhotos.push(await initialImplantPhotoPayload(photo, initialPhotoCache));
      } catch (error) {
        // 사진 한 장을 읽지 못해도 장부 저장 자체는 계속한다.
        console.error("임플란트 사진 처리 실패", error);
        skippedPhotoNames.push(photo.file?.name || photo.name || "이름 없는 사진");
      }
    }
    cleanImplants.push({
      id: implant.id || uid(),
      vendorId: implant.vendorId || "",
      vendor: implant.vendor || "",
      description: implant.description || "",
      photos: initialPhotos.filter((photo) => photo.url || photo.dataUrl),
      pendingPhotoCount: (implant.photos || []).filter(editImplantPhotoNeedsUpload).length
    });
  }
  await setDoc(doc(db, "implantRecords", nextRecordId), {
    id: nextRecordId,
    ...patientNoState,
    ...implantRecordBasePayload(usage),
    implants: cleanImplants,
    sendReady: cleanImplants.length > 0,
    updatedAt: new Date().toISOString(),
    ...(existing?.createdAt ? {} : { createdAt: new Date().toISOString() }),
    ...(existing ? auditUpdateFields() : auditCreateFields())
  }, { merge: true });

  const uploadedImplants = [];
  const uploadTotal = countEditImplantPhotosToUpload(implants);
  let uploadDone = 0;
  let uploadFailed = 0;
  const uploadPhotoCache = new Map();
  notifyImplantPhotoUpload(options.onPhotoProgress, uploadDone, uploadTotal, uploadFailed);
  for (const implant of implants) {
    const implantId = implant.id || uid();
    const photos = (implant.photos || [])
      .filter((photo) => (photo.url || photo.dataUrl) && !editImplantPhotoNeedsUpload(photo))
      .map(cleanImplantPhotoPayload);
    const photoUploadErrors = [];
    for (const photo of implant.photos || []) {
      if (editImplantPhotoNeedsUpload(photo)) {
        try {
          photos.push(await cachedImplantPhotoPayload(
            photo,
            uploadPhotoCache,
            () => uploadImplantPhoto(nextRecordId, implantId, photo, surgeryDate)
          ));
        } catch (error) {
          console.error(error);
          try {
            photos.push(await implantPhotoFallbackPayload(photo, error.message || "사진 업로드 실패"));
          } catch (fallbackError) {
            // 대체 저장(축소본)도 실패하면 해당 사진만 제외하고 계속한다.
            console.error("임플란트 사진 대체 저장 실패", fallbackError);
          }
          photoUploadErrors.push(error.message || "사진 업로드 실패");
          uploadFailed += 1;
        } finally {
          uploadDone += 1;
          notifyImplantPhotoUpload(options.onPhotoProgress, uploadDone, uploadTotal, uploadFailed);
        }
      }
    }
    uploadedImplants.push({
      id: implantId,
      vendorId: implant.vendorId || "",
      vendor: implant.vendor || "",
      description: implant.description || "",
      photos,
      pendingPhotoCount: 0,
      ...(photoUploadErrors.length ? { photoUploadErrors } : {})
    });
  }
  await setDoc(doc(db, "implantRecords", nextRecordId), {
    implants: uploadedImplants,
    updatedAt: new Date().toISOString(),
    hasPhotoUploadError: uploadedImplants.some((implant) => (implant.photoUploadErrors || []).length)
  }, { merge: true });
  return { skippedPhotoNames };
};

const createImplantRecordFromUsage = async (usage, implantDrafts, options = {}) => {
  const validDrafts = implantDrafts.filter((draft) => {
    const vendorId = draft.vendorId || "";
    const vendor = vendorId === "__custom__" ? draft.customVendor : implantVendorById(vendorId)?.name;
    return String(vendor || "").trim() && (String(draft.description || "").trim() || (draft.photos || []).length);
  });
  if (!validDrafts.length) return;
  const recordId = uid();
  const surgery = surgeryById(usage.surgeryId);
  const doctor = departmentById(usage.doctorId);
  const surgeryDate = usage.date || today();
  const implants = [];
  const initialPhotoCache = new Map();
  for (const draft of validDrafts) {
    const vendor = draft.vendorId === "__custom__"
      ? draft.customVendor.trim()
      : (implantVendorById(draft.vendorId)?.name || draft.customVendor || "").trim();
    const initialPhotos = [];
    for (const photo of draft.photos || []) {
      try {
        initialPhotos.push(await initialImplantPhotoPayload(photo, initialPhotoCache));
      } catch (error) {
        // 사진 한 장을 읽지 못해도 장부 생성 자체는 계속한다(장부 누락 방지).
        console.error("임플란트 사진 처리 실패", error);
      }
    }
    implants.push({
      id: draft.id || uid(),
      vendorId: draft.vendorId && draft.vendorId !== "__custom__" ? draft.vendorId : "",
      vendor,
      description: draft.description.trim(),
      photos: initialPhotos.filter((photo) => photo.url || photo.dataUrl),
      pendingPhotoCount: (draft.photos || []).length
    });
  }
  const baseRecord = {
    id: recordId,
    usageId: usage.id,
    surgeryDate,
    surgeryTime: usage.surgeryTime || "",
    patientNo: "",
    caseRoom: caseRoomText(usage),
    caseOrder: caseOrderText(usage),
    department: surgery?.department || inferSurgeryDepartment(surgery?.name || "") || departmentCode(doctor?.name || ""),
    doctorId: usage.doctorId || "",
    surgeonCode: doctor?.name || "",
    surgeryId: usage.surgeryId || "",
    surgeryName: surgery?.name || "",
    implants,
    sendReady: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...auditCreateFields()
  };
  await setDoc(doc(db, "implantRecords", recordId), baseRecord);
  if (options.deferPhotoUpload) {
    return;
  }
  const uploadTotal = validDrafts.reduce((sum, draft) => sum + (draft.photos || []).length, 0);
  let uploadDone = 0;
  let uploadFailed = 0;
  const uploadPhotoCache = new Map();
  notifyImplantPhotoUpload(options.onPhotoProgress, uploadDone, uploadTotal, uploadFailed);
  for (const draft of validDrafts) {
    const implant = implants.find((item) => sameId(item.id, draft.id)) || implants.find((item) => item.vendor === (draft.vendorId === "__custom__" ? draft.customVendor.trim() : (implantVendorById(draft.vendorId)?.name || draft.customVendor || "").trim()));
    const implantId = implant?.id || draft.id || uid();
    const photos = [];
    const photoUploadErrors = [];
    for (const photo of draft.photos || []) {
      try {
        if ((photo.url || photo.dataUrl) && !photo.file && !photo.needsReupload) {
          photos.push(cleanImplantPhotoPayload(photo));
        } else {
          photos.push(await cachedImplantPhotoPayload(
            photo,
            uploadPhotoCache,
            () => uploadImplantPhoto(recordId, implantId, photo, surgeryDate)
          ));
        }
      } catch (error) {
        console.error(error);
        try {
          photos.push(await implantPhotoFallbackPayload(photo, error.message || "사진 업로드 실패"));
        } catch (fallbackError) {
          // 대체 저장(축소본)도 실패하면 해당 사진만 제외하고 계속한다.
          console.error("임플란트 사진 대체 저장 실패", fallbackError);
        }
        photoUploadErrors.push(error.message || "사진 업로드 실패");
        uploadFailed += 1;
      } finally {
        uploadDone += 1;
        notifyImplantPhotoUpload(options.onPhotoProgress, uploadDone, uploadTotal, uploadFailed);
      }
    }
    if (implant) {
      implant.photos = photos;
      implant.pendingPhotoCount = 0;
      if (photoUploadErrors.length) implant.photoUploadErrors = photoUploadErrors;
    }
  }
  await setDoc(doc(db, "implantRecords", recordId), {
    implants,
    updatedAt: new Date().toISOString(),
    hasPhotoUploadError: implants.some((implant) => (implant.photoUploadErrors || []).length)
  }, { merge: true });
};

const bindUse = () => {
  getOcsModule().bind();
  const useDepartment = document.getElementById("useDepartment");
  const departmentSelect = document.getElementById("useDoctor");
  const surgerySelect = document.getElementById("useSurgery");
  const useRestrictNonpay = document.getElementById("useRestrictNonpay");
  const recommendation = document.getElementById("useRecommendation");
  const prescriptionPatternSelect = document.getElementById("usePrescriptionPattern");
  const surgeryDetailInput = document.getElementById("useSurgeryDetail");
  const surgeryDetailOptions = document.getElementById("useSurgeryDetailOptions");
  const prescriptionChecklist = document.getElementById("usePrescriptionChecklist");
  const patternCaseCount = document.getElementById("usePatternCaseCount");
  const togglePrescriptionEdit = document.getElementById("togglePrescriptionEdit");
  const prescriptionMaterialEditor = document.getElementById("prescriptionMaterialEditor");
  const prescriptionMaterialSection = document.getElementById("prescriptionMaterialSection");
  const prescriptionMaterialName = document.getElementById("prescriptionMaterialName");
  const prescriptionOrderOptions = document.getElementById("prescriptionOrderOptions");
  const addPrescriptionMaterial = document.getElementById("addPrescriptionMaterial");
  const selectedUseList = document.getElementById("selectedUseList");
  const productSearch = document.getElementById("useProductSearch");
  const productSearchResults = document.getElementById("useProductSearchResults");
  const form = document.getElementById("useForm");
  const useDate = document.getElementById("useDate");
  const openProductSearch = document.getElementById("openUseProductSearch");
  const closeProductSearch = document.getElementById("closeUseProductSearch");
  const productSearchModal = document.getElementById("useProductSearchModal");
  const resetUseEntryButton = document.getElementById("resetUseEntryForm");
  const implantEnabled = document.getElementById("useImplantEnabled");
  const implantPanel = document.getElementById("implantUsePanel");
  const implantEntriesWrap = document.getElementById("implantVendorEntries");
  const addImplantVendorEntry = document.getElementById("addImplantVendorEntry");
  const commonImplantPhotoList = document.getElementById("commonImplantPhotoList");
  const openCommonImplantGallery = document.getElementById("openCommonImplantGallery");
  const openCommonImplantCamera = document.getElementById("openCommonImplantCamera");
  const commonImplantGallery = document.getElementById("commonImplantGallery");
  const commonImplantCamera = document.getElementById("commonImplantCamera");
  const saveUseDraftButton = document.getElementById("saveUseDraft");
  const useDraftPanel = document.getElementById("useDraftPanel");
  const useDraftStatus = document.getElementById("useDraftStatus");
  const useDraftSummary = document.getElementById("useDraftSummary");
  const editUseDraftButton = document.getElementById("editUseDraft");
  const finalSaveUseDraftButton = document.getElementById("finalSaveUseDraft");
  const cancelUseDraftButton = document.getElementById("cancelUseDraft");
  const caseRoomInput = document.getElementById("caseRoom");
  const caseOrderInput = document.getElementById("caseOrder");
  const implantDrafts = [];
  const commonImplantPhotos = [];
  const autoPatternProductIds = new Set();
  let activeImplantEditPair = "";
  let manualRestrictNonpay = false;
  let useDraftSnapshot = null;
  let useDraftDirty = false;
  let loadedPendingUsageId = "";
  let lastPendingPatientWarningKey = "";
  let lastSavedPatientWarningKey = "";
  let prescriptionEditMode = false;
  let prescriptionDeletedItems = new Map();
  let prescriptionGroupOpenState = new Map();
  if (useDate && !useDate.value) useDate.value = today();
  const selectedUseDate = () => useDate?.value || today();
  const prescriptionCatalog = { ...(window.ORPrescriptionPatterns || {}), patterns: effectivePrescriptionPatterns() };
  const prescriptionNameCatalog = effectivePrescriptionMaterials();
  const normalizedPrescriptionText = normalizedPrescriptionCatalogName;
  const selectedDoctorCode = () => {
    const doctor = departmentById(departmentSelect?.value);
    const text = String(doctor?.name || departmentSelect?.selectedOptions?.[0]?.textContent || "").trim();
    return text.match(/[A-Za-z]+\s*\d+/)?.[0]?.replace(/\s+/g, "").toUpperCase() || text.toUpperCase();
  };
  const patternsForSelectedDoctor = () => prescriptionCatalog.patterns.filter((pattern) => pattern.doctorCode === selectedDoctorCode());
  const selectedPrescriptionPattern = () => prescriptionCatalog.patterns.find((pattern) => pattern.id === prescriptionPatternSelect?.value) || null;
  const surgerySelection = window.ORSurgerySelection.bind({
    patterns: patternsForSelectedDoctor, escapeHtml,
    recent: () => state.usages.filter(u=>u.doctorId===departmentSelect.value).slice().sort((a,b)=>String(b.date).localeCompare(String(a.date))).map(u=>u.surgerySelection?.procedure || window.ORSurgerySelection.metadata(prescriptionCatalog.patterns.find(p=>p.id===u.prescriptionPatternId)).procedure).filter(Boolean).slice(0,5),
    confirmChange: () => !Array.from(prescriptionChecklist?.querySelectorAll('[data-prescription-item]') || []).some(x => x.checked) || confirm("수술 조건을 바꾸면 처방 재료 확인을 다시 해야 합니다. 변경할까요?"),
    onChange: (pattern, selection) => {
      prescriptionPatternSelect.value = pattern?.id || "";
      surgeryDetailInput.value = pattern?.surgery || window.ORSurgerySelection.label(selection);
      const exact = visibleSurgeriesFor(useDepartment.value, departmentSelect.value).filter(x => normalizedPrescriptionText(x.name) === normalizedPrescriptionText(selection.procedure));
      surgerySelect.value = exact.length === 1 ? exact[0].id : "";
      renderPrescriptionPattern({applyProducts:true,resetGroupVisibility:true});
      markUseEntryDirty(); markUseDraftDirty(); refreshUnlinkedWarning();
    }
  });
  const refreshUnlinkedWarning = () => {
    const warning = document.getElementById("useUnlinkedWarning");
    if (!warning) return;
    const checks = collectPrescriptionChecks().filter(x => x.checked && !x.matchedProductId);
    warning.hidden = !checks.length;
    warning.textContent = checks.length ? `재고 차감 없음: ${checks.map(x => x.name).join(", ")}. 이 항목은 확인 기록만 남습니다. 행위료가 아닌 재료는 관리자에게 재고 연결을 확인해 주세요.` : "";
  };
  const filterPrescriptionRows = () => {
    const needle = normalizedPrescriptionCatalogName(document.getElementById("usePrescriptionSearch")?.value);
    let matches=0;
    prescriptionChecklist?.querySelectorAll('.prescription-sheet-row').forEach(row=>{
      row.hidden=Boolean(needle&&!normalizedPrescriptionCatalogName(row.textContent).includes(needle));
      if(!row.hidden)matches++;
    });
    prescriptionChecklist?.querySelectorAll('details').forEach(group=>{
      if(needle){if(group.dataset.beforeSearch===undefined)group.dataset.beforeSearch=String(group.open);group.hidden=!Array.from(group.querySelectorAll('.prescription-sheet-row')).some(r=>!r.hidden);group.open=!group.hidden;}
      else{group.hidden=false;if(group.dataset.beforeSearch!==undefined){group.open=group.dataset.beforeSearch==='true';delete group.dataset.beforeSearch;}}
    });
    const count=document.getElementById('usePrescriptionSearchCount');if(count)count.textContent=needle?`검색 결과 ${matches}항목 · 숨겨진 항목의 선택 상태는 유지됩니다.`:'';
  };
  document.getElementById('usePrescriptionSearch')?.addEventListener('input',filterPrescriptionRows);
  const renderPrescriptionOrderOptions = () => {
    if (!prescriptionOrderOptions) return;
    const section = prescriptionMaterialSection?.value || "공통재료";
    prescriptionOrderOptions.innerHTML = prescriptionNameCatalog
      .filter((item) => item.section === section)
      .map((item) => `<option value="${escapeHtml(item.name)}"></option>`)
      .join("");
  };
  const prescriptionProductMatch = (name) => {
    return prescriptionProductMatchByName(name);
  };
  const prescriptionMaterialGroupOrder = PRESCRIPTION_MATERIAL_GROUPS;
  const prescriptionMaterialGroup = (material) => {
    if (PRESCRIPTION_MATERIAL_GROUPS.includes(material?.managedGroup)) return material.managedGroup;
    const section = material?.section || "공통재료";
    if (section === "수술팩·행위료") return "수술팩";
    const materialNames = [material?.name, ...(Array.isArray(material?.aliases) ? material.aliases : [])].filter(Boolean);
    const matchedProduct = materialNames
      .map((name) => prescriptionProductMatch(name))
      .find(Boolean);
    const knownNonpayName = /FLOSEAL|플로실|M-?CLOT|MEDICLORE|TENDOREGEN|HISTOACRYL|KLOTPAD|EXOFIN|타우로린|TAUROL|HYDROCOOL|VISCOSEAL|HYAZEN|HYAGEN|HEMOSTOP|WOUND CLOT|INTERGUARD|이노그램|INOGRAM|SURGI CURE/i.test(materialNames.join(" "));
    if ((matchedProduct && productCategory(matchedProduct.category) === "비급여") || knownNonpayName) return "비급여";
    if (section === "봉합사") return "Suture material";
    if (section === "GS") return "GS";
    if (section === "URO") return "URO";
    if (section === "약물") return "약물";
    return "일반재료";
  };
  const prescriptionSizeFamily = (material) => {
    if (Object.prototype.hasOwnProperty.call(material || {}, "managedFamily")) return material.managedFamily || "";
    const upper = String(material?.name || "").normalize("NFKC").toUpperCase();
    const hint = String(material?.group || "").normalize("NFKC").toUpperCase();
    if (hint === "일반팩") return "세종 수술팩";
    if (hint === "OS8 HIP PACK") return "YK 수술팩";
    if (hint === "MIS, GS PACK") return "앤티아이 수술팩";
    const familyRules = [
      [/VICRYL PLUS/, "VICRYL PLUS"],
      [/NOVOSYN/, "NOVOSYN"],
      [/REXLON BLUE NYLON/, "REXLON BLUE NYLON"],
      [/^NYLON /, "NYLON"],
      [/BLACK SILK/, "BLACK SILK"],
      [/SOF-?SILK|SOFSILK/, "SOF SILK"],
      [/MERSILK/, "MERSILK"],
      [/^V-LOC 90/, "V-LOC 90"],
      [/ETHIBOND/, "ETHIBOND"],
      [/^PDS (?:1|II VIO)/, "PDS"],
      [/ZIP SONIC/, "ZIP SONIC"],
      [/SKIN STAPLER/, "SKIN STAPLER"],
      [/THREADED K-WIRE/, "THREADED K-WIRE"],
      [/K-WIRE/, "K-WIRE"],
      [/STEINMANN PIN/, "STEINMANN PIN"],
      [/ROLL WIRE/, "ROLL WIRE"],
      [/^OS SPLINT/, "OS SPLINT"],
      [/QPLINT-SHORT ARM/, "QPLINT SHORT ARM"],
      [/QPLINT-LONG ARM/, "QPLINT LONG ARM"],
      [/QPLINT-SHORT LEG/, "QPLINT SHORT LEG"],
      [/QPLINT-LONG LEG/, "QPLINT LONG LEG"],
      [/ALUMINUM SPLINT/, "ALUMINUM SPLINT"],
      [/BAROVAC/, "BAROVAC"],
      [/CROWN TROCAR/, "CROWN TROCAR"],
      [/LAPORT-E/, "LAPORT-E"],
      [/ENDOGARD/, "ENDOGARD"],
      [/LAP BAG/, "LAP BAG"],
      [/LAPLOOP/, "LAPLOOP"],
      [/VASOCLIP/, "VASOCLIP"],
      [/SOUND REACH/, "SOUND REACH"],
      [/SONICURE/, "SONICURE"],
      [/GLOVE PORT/, "GLOVE PORT"],
      [/ANASTOCLIP CLOSURE SYSTEM/, "ANASTOCLIP"],
      [/^OP SITE /, "OP SITE"],
      [/OPSITE POST-OP/, "OPSITE POST-OP"],
      [/COBAN /, "COBAN"],
      [/TEGADERM/, "TEGADERM"],
      [/슈퍼포아/, "슈퍼포아"],
      [/DUAL PATTY/, "DUAL PATTY"],
      [/SURGI CHITO/, "SURGI CHITO"],
      [/COLTRIX TENDOREGEN/, "COLTRIX TENDOREGEN"],
      [/HYAGEN/, "HYAGEN"],
      [/토니밴드/, "토니밴드"],
      [/SCORPION NEEDLE/, "SCORPION NEEDLE"],
      [/CEMEX/, "CEMEX"],
      [/SIMPLEX/, "SIMPLEX"],
      [/DOUJET/, "DOUJET"],
      [/대한리도카인/, "리도카인"],
      [/티씰/, "티씰"],
      [/타코실/, "타코실"],
      [/대한멸균생리식염수/, "멸균생리식염수"],
      [/노보시스/, "노보시스"],
    ];
    return familyRules.find(([pattern]) => pattern.test(upper))?.[1] || "";
  };
  const collectPrescriptionChecks = () => {
    const visibleItems = Array.from(prescriptionChecklist?.querySelectorAll("[data-prescription-item]") || []).map((input) => ({
      name: input.dataset.prescriptionName || "",
      section: input.dataset.prescriptionSection || "공통재료",
      qty: Math.max(0, num(input.closest(".prescription-sheet-row")?.querySelector("[data-prescription-actual-qty]")?.value ?? input.dataset.prescriptionQty ?? 0)),
      defaultQty: Math.max(0, num(input.dataset.prescriptionDefaultQty ?? input.dataset.prescriptionQty ?? 0)),
      checked: input.checked,
      custom: input.dataset.prescriptionCustom === "true",
      frequency: Number(input.dataset.prescriptionFrequency || 0),
      matchedProductId: input.dataset.matchedProductId || ""
    })).filter((item) => item.custom || item.checked || item.qty !== item.defaultQty);
    const deletedItems = Array.from(prescriptionDeletedItems.values()).map((item) => ({
      name: item.name,
      section: item.section || "공통재료",
      qty: 0,
      defaultQty: Math.max(0, num(item.defaultQty || 0)),
      checked: false,
      custom: false,
      deleted: true,
      frequency: Number(item.frequency || 0),
      matchedProductId: item.matchedProductId || ""
    }));
    return [...visibleItems, ...deletedItems];
  };
  const prescriptionSheetRowHtml = (item, index, saved = null) => {
    const matchedProduct = item.inventoryMode === 'excluded' ? null : item.linkedProductId ? productById(item.linkedProductId) : [item.name, ...(Array.isArray(item.aliases) ? item.aliases : [])]
      .map((name) => prescriptionProductMatch(name))
      .find(Boolean) || null;
    const product = matchedProduct?.active === false ? null : matchedProduct;
    const predictedQty = Math.max(0, num(item.qty ?? 0));
    const actualQty = Math.max(0, num(saved?.qty ?? predictedQty));
    const checked = saved?.checked === true;
    const custom = item.custom === true || saved?.custom === true;
    const section = item.section || saved?.section || "공통재료";
    const materialTitle = item.name;
    return `<div class="prescription-sheet-row ${product ? "matched" : ""} ${predictedQty ? "predicted" : ""} ${custom ? "custom" : ""}">
      <input type="checkbox" data-prescription-item="${index}" data-prescription-name="${escapeHtml(item.name)}" data-prescription-section="${escapeHtml(section)}" data-prescription-custom="${custom}" data-prescription-qty="${actualQty}" data-prescription-default-qty="${predictedQty}" data-prescription-frequency="${item.frequency || 0}" data-matched-product-id="${escapeHtml(product?.id || '')}" ${checked ? "checked" : ""} aria-label="${escapeHtml(materialTitle)} 확인">
      <span class="prescription-material-name" title="${escapeHtml(materialTitle)}">${escapeHtml(item.name)}${item.code ? `<small>처방코드 ${escapeHtml(item.code)}</small>` : ''}${product?.orderCode ? `<small> ${escapeHtml(product.orderCode)} · ${escapeHtml(product.stockUnit || '개')}</small>` : ''}</span>
      <input type="number" min="0" value="${actualQty}" data-prescription-actual-qty aria-label="${escapeHtml(item.name)} 사용 수량">
      ${prescriptionEditMode
        ? `<button class="prescription-row-delete" type="button" data-delete-prescription-material title="이번 처방전에서 삭제" aria-label="${escapeHtml(item.name)} 삭제">×</button>`
        : `<span class="prescription-link-status ${product ? "linked" : ""}">${product ? '재고' : item.inventoryMode === 'excluded' ? '제외' : '미연결'}</span>`}
    </div>`;
  };
  const renderPrescriptionPattern = ({ applyProducts = false, savedChecks = [], resetGroupVisibility = false } = {}) => {
    // 새 수술/처방 패턴을 적용할 때는 이전 패턴에서 사용자가 여닫은 상태를 버린다.
    // 아래 activeCount를 기준으로 자동 수량이 있는 묶음만 열리고 나머지는 닫힌다.
    if (resetGroupVisibility) prescriptionGroupOpenState.clear();
    const pattern = selectedPrescriptionPattern();
    const effectiveSavedChecks = Array.isArray(savedChecks) ? savedChecks : [];
    prescriptionDeletedItems = new Map(effectiveSavedChecks
      .filter((item) => item?.deleted && item?.name)
      .map((item) => [normalizedPrescriptionText(item.name), item]));
    if (!pattern) {
      if (patternCaseCount) patternCaseCount.textContent = "0건";
      if (prescriptionChecklist) prescriptionChecklist.innerHTML = `<div class="empty">등록된 처방 수량이 없습니다. 아래 전체 재고 제품에서 실제 사용 재료를 직접 선택하거나 관리자에게 패턴 등록을 요청하세요.</div>`;
      if (applyProducts) {
        autoPatternProductIds.forEach(id => { const check = form.querySelector(`[data-use-product="${id}"]`); if(check) check.checked=false; });
        autoPatternProductIds.clear(); renderSelectedUseList();
      }
      refreshUnlinkedWarning();
      return;
    }
    if (patternCaseCount) patternCaseCount.textContent = pattern.caseCount ? `${pattern.caseCount}건 기반 추천` : "수동 등록 수량";
    const savedByName = new Map(effectiveSavedChecks.filter((item) => !item.deleted).map((item) => [normalizedPrescriptionText(item.name), item]));
    const patternByName = new Map();
    pattern.items.forEach((item) => {
      [item.canonicalName, item.name].filter(Boolean).forEach((name) => {
        const key = normalizedPrescriptionText(name);
        const current = patternByName.get(key);
        if (!current || num(item.qty) > num(current.qty) || Number(item.frequency || 0) > Number(current.frequency || 0)) {
          patternByName.set(key, item);
        }
      });
    });
    const baseMaterials = prescriptionNameCatalog
      .filter((item) => !prescriptionDeletedItems.has(normalizedPrescriptionText(item.name)));
    const customMaterials = effectiveSavedChecks
      .filter((item) => item?.custom && !item.deleted && item.name)
      .filter((item) => !baseMaterials.some((base) => normalizedPrescriptionText(base.name) === normalizedPrescriptionText(item.name)))
      .map((item) => ({ ...item, custom: true }));
    const groups = new Map(prescriptionMaterialGroupOrder.map((groupName) => [groupName, []]));
    [...baseMaterials, ...customMaterials].forEach((material) => {
      const predicted = patternByName.get(normalizedPrescriptionText(material.name)) || (material.aliases || []).map((alias) => patternByName.get(normalizedPrescriptionText(alias))).find(Boolean);
      const saved = savedByName.get(normalizedPrescriptionText(material.name)) || (material.aliases || []).map((alias) => savedByName.get(normalizedPrescriptionText(alias))).find(Boolean);
      groups.get(prescriptionMaterialGroup(material)).push({ material, predicted, saved });
    });
    prescriptionChecklist.innerHTML = prescriptionMaterialGroupOrder.map((groupName, groupIndex) => {
        const rows = groups.get(groupName) || [];
        if (!rows.length) return '';
        const groupKey = groupName;
        const indexedRows = rows.map((row, rowIndex) => ({ ...row, rowIndex }));
        const rowIsActive = ({ predicted, saved }) => num(saved?.qty ?? predicted?.qty ?? 0) > 0 || saved?.checked === true;
        const activeRows = indexedRows.filter(rowIsActive);
        const activeCount = activeRows.length;
        const isOpen = prescriptionGroupOpenState.has(groupKey) ? prescriptionGroupOpenState.get(groupKey) : activeCount > 0;
        const rowsHtml = (items) => items.map(({ material, predicted, saved, rowIndex }) => prescriptionSheetRowHtml(
          { ...material, qty: predicted?.qty || 0, frequency: predicted?.frequency || 0 },
          `${groupIndex}-${rowIndex}`,
          saved
        )).join("");
        const familyBuckets = new Map();
        indexedRows.forEach((row) => {
          const familyName = prescriptionSizeFamily(row.material);
          if (!familyName) return;
          if (!familyBuckets.has(familyName)) familyBuckets.set(familyName, []);
          familyBuckets.get(familyName).push(row);
        });
        const sizeFamilies = Array.from(familyBuckets.entries()).filter(([, familyRows]) => familyRows.length >= 2);
        const familyRowIndexes = new Set(sizeFamilies.flatMap(([, familyRows]) => familyRows.map((row) => row.rowIndex)));
        const standaloneRows = indexedRows.filter((row) => !familyRowIndexes.has(row.rowIndex));
        const renderSizeFamily = ([familyName, familyRows]) => {
          const activeFamilyRows = familyRows.filter(rowIsActive);
          const inactiveFamilyRows = familyRows.filter((row) => !rowIsActive(row));
          let familyRowsHtml = "";
          let inactiveSizeBuffer = [];
          const flushInactiveSizes = () => {
            if (!inactiveSizeBuffer.length) return;
            familyRowsHtml += `<details class="prescription-unused-items prescription-family-unused">
              <summary>다른 규격 ${inactiveSizeBuffer.length}항목 펼치기</summary>
              <div>${rowsHtml(inactiveSizeBuffer)}</div>
            </details>`;
            inactiveSizeBuffer = [];
          };
          if (activeFamilyRows.length) {
            familyRows.forEach((familyRow) => {
              if (!rowIsActive(familyRow)) {
                inactiveSizeBuffer.push(familyRow);
                return;
              }
              flushInactiveSizes();
              familyRowsHtml += rowsHtml([familyRow]);
            });
            flushInactiveSizes();
          } else {
            familyRowsHtml = rowsHtml(inactiveFamilyRows);
          }
          return `<details class="prescription-size-family ${activeFamilyRows.length ? "has-used" : ""}" ${activeFamilyRows.length ? "open" : ""}>
            <summary><span>${escapeHtml(familyName)}</span><span><strong>${activeFamilyRows.length ? `${activeFamilyRows.length} 사용` : ""}</strong><em>${familyRows.length}규격</em></span></summary>
            <div>${familyRowsHtml}</div>
          </details>`;
        };
        const paperOrderBlocks = [
          ...sizeFamilies.map((family) => ({ type: "family", order: Math.min(...family[1].map((row) => row.rowIndex)), family })),
          ...standaloneRows.map((row) => ({ type: "row", order: row.rowIndex, row })),
        ].sort((left, right) => left.order - right.order);
        let paperOrderedRowsHtml = "";
        let inactiveRowBuffer = [];
        const flushInactiveRows = () => {
          if (!inactiveRowBuffer.length) return;
          paperOrderedRowsHtml += `<details class="prescription-unused-items">
            <summary>나머지 재료 ${inactiveRowBuffer.length}항목 펼치기</summary>
            <div>${rowsHtml(inactiveRowBuffer)}</div>
          </details>`;
          inactiveRowBuffer = [];
        };
        paperOrderBlocks.forEach((block) => {
          if (block.type === "row" && !rowIsActive(block.row)) {
            inactiveRowBuffer.push(block.row);
            return;
          }
          flushInactiveRows();
          paperOrderedRowsHtml += block.type === "family" ? renderSizeFamily(block.family) : rowsHtml([block.row]);
        });
        flushInactiveRows();
        return `<details class="prescription-sheet-section prescription-material-group ${activeCount ? "has-used" : ""}" data-prescription-group="${escapeHtml(groupKey)}" ${isOpen ? "open" : ""}>
          <summary><span>${escapeHtml(groupName)}</span><span class="prescription-group-meta"><strong data-prescription-group-used>${activeCount ? `${activeCount} 사용` : ""}</strong><em>${rows.length}항목</em></span></summary>
          <div class="prescription-group-body">
            <div class="prescription-sheet-head"><span>확인</span><span>품명·규격</span><span>수량</span><span></span></div>
            ${paperOrderedRowsHtml}
          </div>
        </details>`;
    }).join("") || `<div class="empty">처방전 재료 마스터를 불러오지 못했습니다.</div>`;
    // 사용자가 이번 케이스에서 의도적으로 삭제한 행은 마스터 누락과 구분한다.
    prescriptionChecklist.insertAdjacentHTML('afterbegin', prescriptionCoverageWarningHtml(pattern, [...prescriptionNameCatalog, ...customMaterials]));
    filterPrescriptionRows();
    refreshUnlinkedWarning();
    if (applyProducts) {
      autoPatternProductIds.forEach((productId) => {
        const previous = form.querySelector(`[data-use-product="${productId}"]`);
        if (previous) previous.checked = false;
      });
      autoPatternProductIds.clear();
      renderSelectedUseList();
      syncImplantDraftsFromSelectedProducts();
      renderImplantDrafts();
    }
  };
  const filterPrescriptionPatterns = ({ preferSurgery = false } = {}) => {
    if (!prescriptionPatternSelect) return;
    const current = prescriptionPatternSelect.value;
    const patterns = patternsForSelectedDoctor();
    if (surgeryDetailOptions) surgeryDetailOptions.innerHTML = patterns.map((pattern) =>
      `<option value="${escapeHtml(pattern.surgery)}">${pattern.caseCount}건 기준</option>`
    ).join("");
    prescriptionPatternSelect.disabled = !patterns.length;
    prescriptionPatternSelect.innerHTML = `<option value="">${patterns.length ? "분석된 수술 선택" : "분석된 처방 패턴 없음"}</option>` + patterns.map((pattern) =>
      `<option value="${escapeHtml(pattern.id)}">${escapeHtml(pattern.surgery)} · ${pattern.caseCount}건</option>`
    ).join("");
    if (patterns.some((pattern) => pattern.id === current)) prescriptionPatternSelect.value = current;
    if (preferSurgery && surgerySelect.value) {
      const surgeryName = normalizedPrescriptionText(surgeryById(surgerySelect.value)?.name);
      const matches = patterns.filter(pattern => normalizedPrescriptionText(window.ORSurgerySelection.metadata(pattern).procedure) === surgeryName);
      prescriptionPatternSelect.value = matches.length === 1 ? matches[0].id : "";
    }
    const selected = selectedPrescriptionPattern();
    const patternChanged = (selected?.id || "") !== current;
    if (selected && (!surgeryDetailInput?.value || preferSurgery)) surgeryDetailInput.value = selected.surgery;
    surgerySelection.refresh(selected);
    renderPrescriptionPattern({ resetGroupVisibility: patternChanged, applyProducts: patternChanged });
  };
  const useEntryPatientFields = () => ({
    date: selectedUseDate(),
    caseRoom: caseRoomInput?.value?.trim() || "",
    caseOrder: caseOrderInput?.value?.trim() || "",
    department: useDepartment?.value || "",
    doctorId: departmentSelect?.value || "",
    surgeryId: surgerySelect?.value || "",
    surgeryDetail: surgeryDetailInput?.value?.trim() || "",
    restrictNonpay: isRestrictOn(),
    surgerySelection: surgerySelection.value()
  });
  const saveUseEntryPatientAutosave = () => {
    const payload = useEntryPatientFields();
    const hasContent = payload.caseRoom || payload.caseOrder || payload.department || payload.doctorId || payload.surgeryId || payload.surgeryDetail;
    if (hasContent) {
      writeUseEntryAutosave(payload);
    } else {
      clearUseEntryAutosave();
    }
  };
  const formCaseKey = () => {
    const room = String(caseRoomInput?.value || "").trim();
    const order = String(caseOrderInput?.value || "").trim();
    return room && order ? `${room}-${order}` : "";
  };
  const pendingUsagePatientKey = (pending) => `${pending?.date || ""}::${caseLabel(pending)}`;
  const matchingPendingUsageForPatient = () => {
    const key = formCaseKey();
    if (!key) return null;
    const date = selectedUseDate();
    return pendingUsagesOpen().find((pending) => {
      if (sameId(pending.id, loadedPendingUsageId)) return false;
      return (pending.date || "") === date && caseLabel(pending) === key;
    }) || null;
  };
  const warnPendingUsagePatientIfNeeded = () => {
    const pending = matchingPendingUsageForPatient();
    if (!pending) return;
    const key = pendingUsagePatientKey(pending);
    if (key === lastPendingPatientWarningKey) return;
    lastPendingPatientWarningKey = key;
    const pendingTime = formatDateTime(pending.updatedAt || pending.createdAt || "");
    const message = [
      "스크럽 확인 대기에 같은 날 같은 케이스 번호의 기록이 있습니다.",
      `케이스: ${caseLabel(pending) || "-"}`,
      pendingTime ? `임시저장: ${pendingTime}` : "",
      "",
      "정말 새로 사용입력 하시겠습니까?",
      "확인: 새 사용입력 계속",
      "취소: 확인 대기 기록 불러오기"
    ].filter(Boolean).join("\n");
    if (confirm(message)) return;
    loadPendingUsageIntoForm(pending);
    saveDoneToast("같은 케이스의 스크럽 확인 대기 기록을 불러왔습니다.");
  };
  const savedUsagePatientKey = (usage) => `${usage?.date || selectedUseDate()}::${caseLabel(usage)}`;
  const matchingSavedUsageForPatient = () => {
    const date = selectedUseDate();
    const key = formCaseKey();
    if (!date || !key) return null;
    return state.usages.find((usage) =>
      (usage.date || "") === date && caseLabel(usage) === key
    ) || null;
  };
  const warnSavedUsagePatientIfNeeded = () => {
    const usage = matchingSavedUsageForPatient();
    if (!usage) return;
    const key = savedUsagePatientKey(usage);
    if (key === lastSavedPatientWarningKey) return;
    lastSavedPatientWarningKey = key;
    const doctor = departmentById(usage.doctorId)?.name || "-";
    const surgery = usage.surgeryDetail || surgeryById(usage.surgeryId)?.name || "-";
    const dateText = (usage.date || selectedUseDate()) === today() ? "오늘" : `${usage.date || selectedUseDate()}에`;
    const message = [
      `이미 ${dateText} 저장된 케이스 번호입니다.`,
      `케이스: ${caseLabel(usage) || "-"}`,
      `기존 기록: ${doctor} · ${surgery}`,
      "",
      "추가로 사용입력하시겠습니까?",
      "확인: 추가 사용입력 계속",
      "취소: 입력을 멈추고 기존 기록을 확인"
    ].join("\n");
    if (confirm(message)) return;
    pendingEditUsageId = usage.id;
    currentView = "edit";
    render();
  };
  const warnPatientReuseIfNeeded = () => {
    warnPendingUsagePatientIfNeeded();
    warnSavedUsagePatientIfNeeded();
  };
  const focusFirstMissingUseEntryField = (missing = []) => {
    const first = missing[0]?.field;
    if (first) first.focus();
  };
  const useDraftRequiredFieldMessage = () => {
    const missing = [
      { label: "수술실", field: caseRoomInput, missing: !String(caseRoomInput?.value || "").trim() },
      { label: "오늘 순서", field: caseOrderInput, missing: !String(caseOrderInput?.value || "").trim() },
      { label: "과", field: useDepartment, missing: !useDepartment.value },
      { label: "원장 코드", field: departmentSelect, missing: !departmentSelect.value },
      { label: "상세 수술명", field: surgeryDetailInput, missing: !String(surgeryDetailInput?.value || "").trim() }
    ].filter((item) => item.missing);
    if (!missing.length) return "";
    focusFirstMissingUseEntryField(missing);
    return [
      "임시저장을 할 수 없습니다.",
      `빠진 항목: ${missing.map((item) => item.label).join(", ")}`,
      "",
      "케이스 기본정보에서 빠진 항목을 선택한 뒤 다시 임시저장을 눌러 주세요."
    ].join("\n");
  };
  const markUseEntryDirty = () => {
    if (currentView !== "use") return;
    useEntryDirty = true;
    saveUseEntryPatientAutosave();
  };
  const setRestrictButton = (value) => {
    manualRestrictNonpay = Boolean(value);
    setRestrictButtonState(useRestrictNonpay, value);
  };
  const isRestrictOn = () => manualRestrictNonpay;
  const currentUseRule = () => state.usageRules.find((rule) =>
    rule.department === useDepartment.value &&
    rule.doctorId === departmentSelect.value &&
    rule.surgeryId === surgerySelect.value
  );
  const selectedUseItems = () => selectedUseItemsFromScope(form);
  const renderSelectedUseList = () => {
    const items = selectedUseItems();
    if (!items.length) {
      selectedUseList.innerHTML = `<span>선택된 제품이 없습니다.</span>`;
      syncImplantDraftsFromSelectedProducts();
      return;
    }
    selectedUseList.innerHTML = selectedUseListHtml(items);
    selectedUseList.querySelectorAll("[data-selected-remove]").forEach((button) => {
      button.addEventListener("click", () => {
        const checkbox = app.querySelector(`[data-use-product="${button.dataset.selectedRemove}"]`);
        if (checkbox) checkbox.checked = false;
        syncRecommendControl(button.dataset.selectedRemove, false);
        markUseEntryDirty();
        renderSelectedUseList();
      });
    });
    selectedUseList.querySelectorAll("[data-selected-qty]").forEach((input) => {
      input.addEventListener("input", () => {
        const linked = app.querySelector(`[data-use-qty="${input.dataset.selectedQty}"]`);
        const checkbox = app.querySelector(`[data-use-product="${input.dataset.selectedQty}"]`);
        const value = Math.max(1, num(input.value));
        if (linked) linked.value = value;
        if (checkbox) checkbox.checked = true;
        syncRecommendControl(input.dataset.selectedQty, true, value);
        markUseEntryDirty();
      });
      input.addEventListener("change", renderSelectedUseList);
    });
    selectedUseList.querySelectorAll("[data-selected-dec], [data-selected-inc]").forEach((button) => {
      button.addEventListener("click", () => {
        const productId = button.dataset.selectedDec || button.dataset.selectedInc;
        const linked = app.querySelector(`[data-use-qty="${productId}"]`);
        const checkbox = form.querySelector(`[data-use-product="${productId}"]`);
        const currentQty = Math.max(1, num(linked?.value || 1));
        const nextQty = button.dataset.selectedDec ? Math.max(1, currentQty - 1) : currentQty + 1;
        if (linked) linked.value = nextQty;
        if (checkbox) checkbox.checked = true;
        syncRecommendControl(productId, true, nextQty);
        markUseEntryDirty();
        renderSelectedUseList();
      });
    });
    syncImplantDraftsFromSelectedProducts();
  };
  const selectUseProduct = (productId, qty = 1) => {
    const checkbox = form.querySelector(`[data-use-product="${productId}"]`);
    const qtyInput = form.querySelector(`[data-use-qty="${productId}"]`);
    if (checkbox) checkbox.checked = true;
    if (qtyInput) qtyInput.value = Math.max(1, num(qty));
    syncRecommendControl(productId, true, qty);
    markUseEntryDirty();
    renderSelectedUseList();
  };
  const addImplantDraft = () => {
    implantDrafts.push(emptyImplantDraft());
    renderImplantDrafts();
  };
  const renderCommonImplantPhotos = () => {
    if (!commonImplantPhotoList) return;
    commonImplantPhotoList.innerHTML = commonImplantPhotosHtml(commonImplantPhotos);
  };
  const addCommonImplantPhotos = (files = []) => {
    addCommonImplantPhotosFromFiles(commonImplantPhotos, files);
    renderCommonImplantPhotos();
  };
  const findCommonImplantPhoto = (id) => commonImplantPhotoById(commonImplantPhotos, id);
  const mergeDuplicateImplantDrafts = () => mergeDuplicateImplantDraftsInList(implantDrafts);
  const syncImplantDraftsFromSelectedProducts = () => {
    const targets = implantVendorTargetsFromUseItems(selectedUseItems());
    const targetKeys = new Set(targets.map((target) => target.key));
    let changed = false;
    for (let index = implantDrafts.length - 1; index >= 0; index -= 1) {
      const draft = implantDrafts[index];
      if (draft.autoSource === "product" && !targetKeys.has(draft.autoCompanyKey) && !implantDraftHasManualContent(draft)) {
        implantDrafts.splice(index, 1);
        changed = true;
      }
    }
    if (mergeDuplicateImplantDrafts()) changed = true;
    targets.forEach((target) => {
      const existing = findImplantEntryByVendorTarget(implantDrafts, target);
      if (existing) {
        if (!existing.autoCompanyKey) existing.autoCompanyKey = target.key;
        const existingDescription = String(existing.description || "").trim();
        const targetDescription = String(target.description || "").trim();
        if (!existing.autoSource && (!existingDescription || existingDescription === targetDescription)) existing.autoSource = "product";
        if (existing.vendorId !== target.vendorId || existing.customVendor !== target.customVendor || existing.vendor !== target.vendor) {
          existing.vendorId = target.vendorId;
          existing.customVendor = target.customVendor;
          existing.vendor = target.vendor;
          changed = true;
        }
        if (implantDraftCanAutoUpdateDescription(existing) && existing.description !== target.description) {
          existing.description = target.description;
          existing.autoDescription = target.description;
          changed = true;
        } else if (existing.autoDescription !== target.description) {
          existing.autoDescription = target.description;
        }
        return;
      }
      const reusable = implantDrafts.find((draft) => !draft.autoSource && !implantDraftVendorName(draft) && !implantRowHasContent(draft));
      if (reusable) {
        Object.assign(reusable, {
          vendorId: target.vendorId,
          customVendor: target.customVendor,
          vendor: target.vendor,
          description: target.description,
          autoDescription: target.description,
          autoSource: "product",
          autoCompanyKey: target.key
        });
        changed = true;
        return;
      }
      implantDrafts.push({
        id: uid(),
        vendorId: target.vendorId,
        customVendor: target.customVendor,
        vendor: target.vendor,
        description: target.description,
        photos: [],
        autoSource: "product",
        autoDescription: target.description,
        autoCompanyKey: target.key
      });
      changed = true;
    });
    if (targets.length && implantEnabled) {
      if (!implantEnabled.checked) {
        implantEnabled.checked = true;
        changed = true;
      }
      if (implantPanel) implantPanel.hidden = false;
    } else if (!targets.length && implantEnabled?.checked && implantDrafts.length === 0) {
      implantEnabled.checked = false;
      if (implantPanel) implantPanel.hidden = true;
      changed = true;
    }
    if (changed) renderImplantDrafts();
  };
  const implantDraftById = (id) => implantDraftByIdFromList(implantDrafts, id);
  const currentImplantDraftPayload = () => {
    const implantWillSave = implantEnabled?.checked;
    if (implantWillSave) mergeDuplicateImplantDrafts();
    return implantDraftPayloadFromList(implantDrafts, implantWillSave);
  };
  const renderImplantDrafts = () => {
    implantEntriesWrap.innerHTML = implantDraftsHtml(implantDrafts, commonImplantPhotos.length);
  };
  const resetUseEntryForm = () => {
    const hasInput = caseRoomInput?.value?.trim() ||
      caseOrderInput?.value?.trim() ||
      useDepartment.value ||
      departmentSelect.value ||
      surgerySelect.value ||
      selectedUseItems().length ||
      implantDrafts.length ||
      commonImplantPhotos.length ||
      useDraftSnapshot;
    if (hasInput && !confirm("현재 사용입력 내용을 비우고 새 케이스를 입력할까요? 임시저장 대기 기록은 삭제되지 않습니다.")) return;
    if (useDate) useDate.value = today();
    if (caseRoomInput) caseRoomInput.value = "";
    if (caseOrderInput) caseOrderInput.value = "";
    useDepartment.value = "";
    departmentSelect.value = "";
    surgerySelect.value = "";
    if (surgeryDetailInput) surgeryDetailInput.value = "";
    if (prescriptionPatternSelect) {
      prescriptionPatternSelect.value = "";
      prescriptionPatternSelect.disabled = true;
    }
    prescriptionEditMode = false;
    prescriptionDeletedItems = new Map();
    if (togglePrescriptionEdit) {
      togglePrescriptionEdit.textContent = "재료 편집";
      togglePrescriptionEdit.setAttribute("aria-expanded", "false");
    }
    if (prescriptionMaterialEditor) prescriptionMaterialEditor.hidden = true;
    if (prescriptionMaterialName) prescriptionMaterialName.value = "";
    setRestrictButton(false);
    resetUseProductControls(form);
    implantDrafts.splice(0, implantDrafts.length);
    commonImplantPhotos.splice(0, commonImplantPhotos.length);
    autoPatternProductIds.clear();
    activeImplantEditPair = "";
    loadedPendingUsageId = "";
    lastPendingPatientWarningKey = "";
    lastSavedPatientWarningKey = "";
    useDraftSnapshot = null;
    useDraftDirty = false;
    if (implantEnabled) implantEnabled.checked = false;
    if (implantPanel) implantPanel.hidden = true;
    if (useDraftPanel) useDraftPanel.hidden = true;
    if (productSearch) productSearch.value = "";
    if (productSearchResults) productSearchResults.innerHTML = `<div class="empty">제품명을 입력해 주세요.</div>`;
    filterUseOptions();
    surgerySelection.refresh();
    renderUseRecommendation();
    renderPrescriptionPattern();
    renderSelectedUseList();
    renderCommonImplantPhotos();
    renderImplantDrafts();
    resetUseEntryProtection();
    setStatus("새 케이스 입력을 시작할 수 있습니다.", "ok");
    caseRoomInput?.focus();
  };
  const collectUseDraftSnapshot = () => {
    const requiredMessage = useDraftRequiredFieldMessage();
    if (requiredMessage) {
      alert(requiredMessage);
      return null;
    }
    if (!form.reportValidity()) return null;
    const caseRoom = String(caseRoomInput?.value || "").trim();
    const caseOrder = String(caseOrderInput?.value || "").trim();
    const caseMessage = caseNumberValidationMessage(caseRoom, caseOrder);
    if (caseMessage) {
      alert(caseMessage);
      (caseRoom ? caseOrderInput : caseRoomInput)?.focus();
      return null;
    }
    const useItems = selectedUseItems();
    const implantDraftPayload = currentImplantDraftPayload();
    const prescriptionChecks = collectPrescriptionChecks();
    const validationMessage = useDraftValidationMessage(useItems, implantDraftPayload, prescriptionChecks);
    if (validationMessage) {
      alert(validationMessage);
      return null;
    }
    return buildUseDraftSnapshot({
      date: selectedUseDate(),
      caseRoom,
      caseOrder,
      doctorId: departmentSelect.value,
      surgeryId: surgerySelect.value,
      doctorText: departmentSelect.selectedOptions[0]?.textContent || "-",
      surgeryText: surgerySelect.selectedOptions[0]?.textContent || "-",
      surgeryDetail: surgeryDetailInput?.value?.trim() || "",
      enteredBy: draftUserText(),
      useItems,
      implantDraftPayload,
      prescriptionPatternId: prescriptionPatternSelect?.value || "",
      prescriptionChecks,
      surgerySelection: surgerySelection.value()
    });
  };
  const pendingUsagePhotoPayload = async (pendingId, draft, photo, date, index, onProgress, cache = null) => {
    if (photo.url && photo.path && !photo.needsReupload) return cleanImplantPhotoPayload(photo);
    if (photo.dataUrl && !photo.file && !photo.preview && !photo.editedPreview) {
      return { ...cleanImplantPhotoPayload(photo), needsReupload: true };
    }
    const cacheKey = implantPhotoCacheKey(photo);
    if (cacheKey && cache?.has(cacheKey)) {
      if (typeof onProgress === "function") onProgress();
      return { ...cloneImplantPhotoPayload(cache.get(cacheKey), photo), needsReupload: true };
    }
    try {
      const uploaded = await implantPhotoFallbackPayload(photo, "Storage upload pending");
      if (cacheKey && cache) cache.set(cacheKey, uploaded);
      if (typeof onProgress === "function") onProgress();
      return { ...cloneImplantPhotoPayload(uploaded, photo), needsReupload: true };
    } catch (error) {
      console.error(error);
      if (typeof onProgress === "function") onProgress(true);
      throw error;
    }
  };
  const buildPendingUsagePayload = async (snapshot, pendingId, onProgress) => {
    const existingPending = loadedPendingUsageId ? pendingUsageById(loadedPendingUsageId) : null;
    const implantDraftsPayload = [];
    const pendingPhotoCache = new Map();
    for (const draft of snapshot.implantDraftPayload) {
      const photos = [];
      for (let index = 0; index < (draft.photos || []).length; index += 1) {
        photos.push(await pendingUsagePhotoPayload(pendingId, draft, draft.photos[index], snapshot.date || today(), index, onProgress, pendingPhotoCache));
      }
      const vendor = draft.vendorId === "__custom__"
        ? draft.customVendor
        : (implantVendorById(draft.vendorId)?.name || draft.customVendor || draft.vendor || "");
      implantDraftsPayload.push({
        id: draft.id || uid(),
        vendorId: draft.vendorId || "",
        customVendor: draft.customVendor || "",
        vendor,
        description: draft.description || "",
        autoSource: draft.autoSource || "",
        autoDescription: draft.autoDescription || "",
        autoCompanyKey: draft.autoCompanyKey || "",
        photos: photos.filter((photo) => photo.url || photo.dataUrl)
      });
    }
    return {
      id: pendingId,
      status: "pending",
      caseRoom: snapshot.caseRoom,
      caseOrder: snapshot.caseOrder,
      doctorId: departmentSelect.value,
      surgeryId: surgerySelect.value,
      surgeryDetail: snapshot.surgeryDetail || "",
      surgerySelection: snapshot.surgerySelection || null,
      date: snapshot.date || today(),
      productItems: snapshot.useItems.map((item) => ({ productId: item.productId, qty: Math.max(1, num(item.qty)) })),
      prescriptionPatternId: snapshot.prescriptionPatternId || "",
      prescriptionChecks: snapshot.prescriptionChecks || [],
      implantDrafts: implantDraftsPayload,
      draftSavedBy: snapshot.enteredBy,
      enteredBy: currentAuditUser(),
      createdAt: existingPending?.createdAt || snapshot.enteredAt,
      updatedAt: new Date().toISOString(),
      ...(existingPending ? auditUpdateFields() : auditCreateFields())
    };
  };
  const savePendingUsageDraft = async (snapshot) => {
    if (!db) {
      alert("Firebase 연결 후 임시저장을 사용할 수 있습니다.");
      return null;
    }
    const pendingId = loadedPendingUsageId || uid();
    const totalPhotos = pendingUsagePhotoCount(snapshot.implantDraftPayload);
    let donePhotos = 0;
    let failedPhotos = 0;
    const payload = await buildPendingUsagePayload(snapshot, pendingId, (failed) => {
      donePhotos += 1;
      if (failed) failedPhotos += 1;
      showSaveToast(pendingUsagePhotoProgressMessage(donePhotos, totalPhotos, failedPhotos), failedPhotos ? "error" : "saving", { hold: donePhotos < totalPhotos });
    });
    suppressPendingUsagesRender = true;
    await setDoc(doc(db, "pendingUsages", pendingId), payload, { merge: true });
    loadedPendingUsageId = pendingId;
    return payload;
  };
  const renderUseDraftPanel = () => {
    if (!useDraftPanel || !useDraftSummary || !useDraftSnapshot) {
      if (useDraftPanel) useDraftPanel.hidden = true;
      return;
    }
    useDraftPanel.hidden = false;
    setUseDraftPanelState({
      status: useDraftStatus,
      finalSaveButton: finalSaveUseDraftButton,
      saveButton: saveUseDraftButton,
      dirty: useDraftDirty,
      hasSnapshot: Boolean(useDraftSnapshot)
    });
    useDraftSummary.innerHTML = useDraftSummaryHtml(useDraftSnapshot);
  };
  const markUseDraftDirty = () => {
    if (!useDraftSnapshot || useDraftDirty) return;
    useDraftDirty = true;
    renderUseDraftPanel();
  };
  const loadPendingUsageIntoForm = (pending) => {
    document.getElementById('manualUseEntry').open = true;
    if (!pending) return;
    if (useDate) useDate.value = pending.date || today();
    if (caseRoomInput) caseRoomInput.value = caseRoomText(pending);
    if (caseOrderInput) caseOrderInput.value = caseOrderText(pending);
    const doctor = departmentById(pending.doctorId);
    if (doctor) {
      useDepartment.value = departmentCode(doctor.name);
      filterUseOptions();
      departmentSelect.value = pending.doctorId || "";
      filterUseOptions();
    }
    surgerySelect.value = pending.surgeryId || "";
    filterPrescriptionPatterns();
    if (prescriptionPatternSelect) prescriptionPatternSelect.value = pending.prescriptionPatternId || "";
    if (surgeryDetailInput) surgeryDetailInput.value = pending.surgeryDetail || selectedPrescriptionPattern()?.surgery || "";
    surgerySelection.refresh(selectedPrescriptionPattern(), pending.surgerySelection || null);
    renderPrescriptionPattern({ savedChecks: pending.prescriptionChecks || [], resetGroupVisibility: true });
    renderUseRecommendation();
    applyPendingProductItemsToForm(form, pending.productItems || []);
    autoPatternProductIds.clear();
    renderSelectedUseList();
    implantDrafts.splice(0, implantDrafts.length, ...pendingImplantDraftsFromRecord(pending));
    if (implantEnabled) implantEnabled.checked = implantDrafts.length > 0;
    if (implantPanel) implantPanel.hidden = !implantDrafts.length;
    loadedPendingUsageId = pending.id || "";
    syncImplantDraftsFromSelectedProducts();
    renderImplantDrafts();
    useDraftSnapshot = collectUseDraftSnapshot();
    if (useDraftSnapshot) {
      useDraftSnapshot.enteredBy = pending.draftSavedBy || pending.enteredBy?.name || pending.enteredBy?.loginId || useDraftSnapshot.enteredBy;
      useDraftSnapshot.enteredAt = pending.updatedAt || pending.createdAt || useDraftSnapshot.enteredAt;
    }
    useDraftDirty = false;
    useEntryDirty = true;
    saveUseEntryPatientAutosave();
    renderUseDraftPanel();
    useDraftPanel?.scrollIntoView({ behavior: "smooth", block: "center" });
  };
  const updateImplantDraftFromInput = (target) => {
    const vendorSelect = target.closest("[data-implant-draft]")?.querySelector("[data-implant-vendor-select]");
    const id = target.dataset.implantVendorSelect || target.dataset.implantVendorCustom || target.dataset.implantDescription || vendorSelect?.dataset.implantVendorSelect;
    const draft = implantDraftById(id);
    if (!draft) return;
    if (target.matches("[data-implant-vendor-select]")) {
      draft.vendorId = target.value;
      renderImplantDrafts();
    } else if (target.matches("[data-implant-vendor-custom]")) {
      draft.customVendor = target.value;
    } else if (target.matches("[data-implant-description]")) {
      draft.description = target.value;
    }
  };
  const parseImplantPair = (value) => {
    return implantDraftPhotoPair(implantDrafts, value);
  };
  const refreshImplantPhotoEditor = () => {
    const { photo } = parseImplantPair(activeImplantEditPair);
    const image = document.getElementById("implantPhotoModalImage");
    const cropButton = document.getElementById("implantModalCrop");
    if (!photo || !image) return;
    image.src = implantPhotoViewSrc(photo);
    applyImplantModalPhotoState(image, photo);
    showImplantPhotoEditTools();
    if (cropButton) cropButton.textContent = "자르기 영역 다시잡기";
  };
  const openImplantPhotoEditor = async (pair) => {
    activeImplantEditPair = pair;
    const { photo } = parseImplantPair(pair);
    if (!photo) return;
    showImplantPhotoModal(implantPhotoViewSrc(photo));
    activeImplantCropPhoto = photo;
    activeImplantCropApply = async (changedPhoto) => {
      await refreshEditedImplantPreview(changedPhoto);
      markUseEntryDirty();
      renderImplantDrafts();
      refreshImplantPhotoEditor();
    };
    refreshImplantPhotoEditor();
    await enableImplantCropFrame(photo);
  };
  const renderProductSearchResults = () => {
    const query = productSearch.value;
    if (!query) {
      productSearchResults.innerHTML = `<div class="empty">제품명을 입력해 주세요.</div>`;
      return;
    }
    const results = useProductSearchResults(state.products, query);
    const resultHint = results.length > 12 ? `<p class="helper" role="status">검색 결과 ${results.length}개 중 12개 표시 · 코드나 규격을 더 입력하면 원하는 제품을 찾기 쉽습니다.</p>` : '';
    productSearchResults.innerHTML = resultHint + productSearchResultsHtml(results.slice(0, 12), selectedUseItems());
    productSearchResults.querySelectorAll("[data-search-product]").forEach((input) => {
      input.addEventListener("change", () => {
        const qty = searchProductQtyValue(productSearchResults, input.value);
        if (input.checked) {
          selectUseProduct(input.value, qty);
          return;
        }
        clearSearchProductFromUseForm(input.value, form);
        markUseEntryDirty();
        renderSelectedUseList();
      });
    });
    productSearchResults.querySelectorAll("[data-search-qty]").forEach((input) => {
      input.addEventListener("input", () => selectUseProduct(input.dataset.searchQty, input.value));
    });
  };
  const renderUseRecommendation = () => {
    recommendation.innerHTML = "";
    recommendation.hidden = true;
    app.querySelectorAll("[data-use-product]").forEach((input) => { input.closest(".check-card").style.display = ""; });
    renderSelectedUseList();
  };
  const filterUseOptions = () => {
    const department = useDepartment.value;
    const currentDoctor = departmentSelect.value;
    const currentSurgery = surgerySelect.value;
    const doctors = department
      ? state.doctors.filter(item => item.active !== false).sort(byName).filter((item) => departmentCode(item.name) === department)
      : [];
    departmentSelect.innerHTML = `<option value="">${department ? "원장 코드 선택" : "과를 먼저 선택하세요"}</option>` + doctors
      .map((item) => `<option value="${item.id}">${escapeHtml(item.name)}</option>`)
      .join("");
    if (doctors.some((item) => item.id === currentDoctor)) departmentSelect.value = currentDoctor;
    const surgeries = department && departmentSelect.value
      ? visibleSurgeriesFor(department, departmentSelect.value)
      : [];
    surgerySelect.innerHTML = `<option value="">${department && departmentSelect.value ? "수술 선택" : "원장 코드를 먼저 선택하세요"}</option>` + surgeries
      .map((item) => `<option value="${item.id}">${escapeHtml(item.department || inferSurgeryDepartment(item.name))} - ${escapeHtml(item.name)}${isCommonSurgery(item) ? "" : " · 전용"}</option>`)
      .join("");
    if (surgeries.some((item) => item.id === currentSurgery)) surgerySelect.value = currentSurgery;
    renderUseRecommendation();
  };
  const restoreUseEntryPatientAutosave = () => {
    const draft = readUseEntryAutosave();
    if (!draft) return;
    const hasCurrentInput = caseRoomInput?.value?.trim() ||
      caseOrderInput?.value?.trim() ||
      useDepartment.value ||
      departmentSelect.value ||
      surgerySelect.value;
    if (hasCurrentInput) return;
    if (useDate) useDate.value = draft.date || today();
    if (caseRoomInput) caseRoomInput.value = draft.caseRoom || "";
    if (caseOrderInput) caseOrderInput.value = draft.caseOrder || "";
    useDepartment.value = draft.department || "";
    filterUseOptions();
    departmentSelect.value = draft.doctorId || "";
    filterUseOptions();
    surgerySelect.value = draft.surgeryId || "";
    filterPrescriptionPatterns();
    if (surgeryDetailInput) surgeryDetailInput.value = draft.surgeryDetail || "";
    if (draft.surgerySelection) {
      const matches=window.ORSurgerySelection.match(patternsForSelectedDoctor(),draft.surgerySelection);
      prescriptionPatternSelect.value=matches.length===1?matches[0].id:'';
      surgerySelection.refresh(matches.length===1?matches[0]:null,draft.surgerySelection);
      renderPrescriptionPattern({resetGroupVisibility:true});
    }
    setRestrictButton(Boolean(draft.restrictNonpay));
    renderUseRecommendation();
    useEntryDirty = true;
    setStatus("작성 중이던 케이스 기본정보를 복원했습니다.", "ok");
  };
  restoreUseEntryPatientAutosave();
  useDepartment.addEventListener("change", () => {
    filterUseOptions();
    filterPrescriptionPatterns();
    markUseEntryDirty();
  });
  departmentSelect.addEventListener("change", () => {
    filterUseOptions();
    filterPrescriptionPatterns();
    markUseEntryDirty();
  });
  surgerySelect.addEventListener("change", () => {
    renderUseRecommendation();
    filterPrescriptionPatterns({ preferSurgery: true });
    markUseEntryDirty();
  });
  prescriptionPatternSelect?.addEventListener("change", () => {
    const pattern = selectedPrescriptionPattern();
    if (surgeryDetailInput && pattern) surgeryDetailInput.value = pattern.surgery;
    surgerySelection.refresh(pattern);
    renderPrescriptionPattern({ applyProducts: true, resetGroupVisibility: true });
    markUseEntryDirty();
  });
  surgeryDetailInput?.addEventListener("change", () => {
    const exact = patternsForSelectedDoctor().find((pattern) => normalizedPrescriptionText(pattern.surgery) === normalizedPrescriptionText(surgeryDetailInput.value));
    if (exact && prescriptionPatternSelect.value !== exact.id) {
      prescriptionPatternSelect.value = exact.id;
      surgerySelection.refresh(exact);
      renderPrescriptionPattern({ applyProducts: true, resetGroupVisibility: true });
    } else if (!exact) {
      prescriptionPatternSelect.value = '';
      surgerySelection.refresh(null, {procedure:surgeryDetailInput.value.trim(),regions:[],levelCount:0});
      renderPrescriptionPattern({applyProducts:true,resetGroupVisibility:true});
    }
    markUseEntryDirty();
  });
  const syncPrescriptionRowToProduct = (input) => {
    if (!input) return;
    const productId = input.dataset.matchedProductId;
    if (productId) {
      const productCheckbox = form.querySelector(`[data-use-product="${productId}"]`);
      const qtyInput = form.querySelector(`[data-use-qty="${productId}"]`);
      const total = Array.from(prescriptionChecklist.querySelectorAll('[data-prescription-item]')).filter(row => row.checked && row.dataset.matchedProductId === productId).reduce((sum, row) => sum + num(row.closest('.prescription-sheet-row').querySelector('[data-prescription-actual-qty]').value), 0);
      if (productCheckbox) productCheckbox.checked = total > 0;
      if (qtyInput) qtyInput.value = Math.max(1, total);
      if (total > 0) autoPatternProductIds.add(productId);
      else autoPatternProductIds.delete(productId);
      renderSelectedUseList();
      syncImplantDraftsFromSelectedProducts();
      renderImplantDrafts();
    }
    refreshUnlinkedWarning();
    markUseEntryDirty();
  };
  togglePrescriptionEdit?.addEventListener("click", () => {
    const savedChecks = collectPrescriptionChecks();
    prescriptionEditMode = !prescriptionEditMode;
    togglePrescriptionEdit.textContent = prescriptionEditMode ? "편집 완료" : "재료 편집";
    togglePrescriptionEdit.setAttribute("aria-expanded", String(prescriptionEditMode));
    if (prescriptionMaterialEditor) prescriptionMaterialEditor.hidden = !prescriptionEditMode;
    renderPrescriptionPattern({ savedChecks });
    if (prescriptionEditMode) prescriptionMaterialName?.focus();
  });
  addPrescriptionMaterial?.addEventListener("click", () => {
    const pattern = selectedPrescriptionPattern();
    if (!pattern) {
      alert("원장별 상세 수술을 먼저 선택해 주세요.");
      prescriptionPatternSelect?.focus();
      return;
    }
    const enteredValue = prescriptionMaterialName?.value?.trim() || "";
    const selectedOrder = prescriptionNameCatalog.find((item) => normalizedPrescriptionText(item.name) === normalizedPrescriptionText(enteredValue));
    if (!enteredValue) {
      alert("추가할 재료의 품명·규격을 입력해 주세요.");
      prescriptionMaterialName?.focus();
      return;
    }
    if (!selectedOrder) {
      alert("처방종류 파일에 있는 정식 명칭을 선택해 주세요.");
      prescriptionMaterialName?.focus();
      return;
    }
    const name = selectedOrder.name;
    const section = selectedOrder.section || prescriptionMaterialSection?.value || "공통재료";
    const duplicate = Array.from(prescriptionChecklist?.querySelectorAll("[data-prescription-name]") || [])
      .some((input) => normalizedPrescriptionText(input.dataset.prescriptionName) === normalizedPrescriptionText(name));
    if (duplicate) {
      alert("이미 처방전에 있는 재료입니다. 해당 행의 수량을 입력해 주세요.");
      prescriptionMaterialName?.focus();
      return;
    }
    const savedChecks = collectPrescriptionChecks();
    savedChecks.push({ name, section, qty: 1, defaultQty: 0, checked: true, custom: true, frequency: 0, matchedProductId: "" });
    renderPrescriptionPattern({ savedChecks });
    const addedInput = Array.from(prescriptionChecklist?.querySelectorAll("[data-prescription-name]") || [])
      .find((input) => normalizedPrescriptionText(input.dataset.prescriptionName) === normalizedPrescriptionText(name));
    syncPrescriptionRowToProduct(addedInput);
    if (prescriptionMaterialName) {
      prescriptionMaterialName.value = "";
      prescriptionMaterialName.focus();
    }
  });
  prescriptionMaterialSection?.addEventListener("change", () => {
    renderPrescriptionOrderOptions();
    if (prescriptionMaterialName) prescriptionMaterialName.value = "";
  });
  prescriptionMaterialName?.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    addPrescriptionMaterial?.click();
  });
  prescriptionChecklist?.addEventListener("click", (event) => {
    const deleteButton = event.target.closest?.("[data-delete-prescription-material]");
    if (!deleteButton) return;
    const row = deleteButton.closest(".prescription-sheet-row");
    const input = row?.querySelector("[data-prescription-item]");
    if (!input) return;
    const name = input.dataset.prescriptionName || "";
    if (!confirm(`'${name}' 재료를 이번 처방전에서 삭제할까요?`)) return;
    const normalizedName = normalizedPrescriptionText(name);
    let savedChecks = collectPrescriptionChecks()
      .filter((item) => normalizedPrescriptionText(item.name) !== normalizedName);
    if (input.checked) {
      input.checked = false;
      syncPrescriptionRowToProduct(input);
    }
    if (input.dataset.prescriptionCustom !== "true") {
      savedChecks.push({
        name,
        section: input.dataset.prescriptionSection || "공통재료",
        qty: 0,
        defaultQty: Math.max(0, num(input.dataset.prescriptionDefaultQty || 0)),
        checked: false,
        custom: false,
        deleted: true,
        frequency: Number(input.dataset.prescriptionFrequency || 0),
        matchedProductId: input.dataset.matchedProductId || ""
      });
    }
    renderPrescriptionPattern({ savedChecks });
    markUseEntryDirty();
  });
  prescriptionChecklist?.addEventListener("toggle", (event) => {
    const group = event.target.closest?.("[data-prescription-group]");
    if (!group || event.target !== group) return;
    prescriptionGroupOpenState.set(group.dataset.prescriptionGroup || "", group.open);
  }, true);
  prescriptionChecklist?.addEventListener("change", (event) => {
    const row = event.target.closest?.(".prescription-sheet-row");
    const input = row?.querySelector("[data-prescription-item]");
    if (!input) return;
    const qtyInput = row.querySelector("[data-prescription-actual-qty]");
    if (event.target.matches("[data-prescription-actual-qty]")) input.checked = num(qtyInput?.value) > 0;
    if (event.target.matches("[data-prescription-item]") && input.checked && num(qtyInput?.value) <= 0) qtyInput.value = 1;
    syncPrescriptionRowToProduct(input);
    const group = row.closest("[data-prescription-group]");
    if (group) {
      const activeCount = Array.from(group.querySelectorAll(".prescription-sheet-row")).filter((groupRow) => {
        const checkbox = groupRow.querySelector("[data-prescription-item]");
        const groupQty = groupRow.querySelector("[data-prescription-actual-qty]");
        return checkbox?.checked || num(groupQty?.value) > 0;
      }).length;
      const used = group.querySelector("[data-prescription-group-used]");
      if (used) used.textContent = activeCount ? `${activeCount} 사용` : "";
      group.classList.toggle("has-used", activeCount > 0);
    }
  });
  renderPrescriptionOrderOptions();
  useRestrictNonpay?.addEventListener("click", () => {
    setRestrictButton(!isRestrictOn());
    markUseEntryDirty();
    renderUseRecommendation();
  });
  resetUseEntryButton?.addEventListener("click", resetUseEntryForm);
  [caseRoomInput, caseOrderInput].forEach((input) => {
    input?.addEventListener("input", warnPatientReuseIfNeeded);
    input?.addEventListener("change", warnPatientReuseIfNeeded);
    input?.addEventListener("blur", warnPatientReuseIfNeeded);
  });
  useDate?.addEventListener("change", warnPatientReuseIfNeeded);
  form.querySelectorAll("[data-use-product], [data-use-qty]").forEach((input) => {
    const syncAndRender = () => {
      if (input.dataset.useProduct) {
        const qtyInput = form.querySelector(`[data-use-qty="${input.dataset.useProduct}"]`);
        syncRecommendControl(input.dataset.useProduct, input.checked, qtyInput?.value || 1);
      }
      if (input.dataset.useQty) {
        const checkbox = form.querySelector(`[data-use-product="${input.dataset.useQty}"]`);
        syncRecommendControl(input.dataset.useQty, Boolean(checkbox?.checked), input.value);
      }
      markUseEntryDirty();
      renderSelectedUseList();
    };
    input.addEventListener("change", syncAndRender);
    input.addEventListener("input", syncAndRender);
  });
  app.querySelectorAll("[data-load-pending-usage]").forEach((button) => {
    button.addEventListener("click", () => {
      const pending = pendingUsageById(button.dataset.loadPendingUsage);
      if (!pending) {
        alert("대기 기록을 찾을 수 없습니다. 화면을 새로고침해 주세요.");
        return;
      }
      loadPendingUsageIntoForm(pending);
      saveDoneToast("임시저장 기록을 불러왔습니다.");
    });
  });
  app.querySelectorAll("[data-delete-pending-usage]").forEach((button) => {
    button.addEventListener("click", async () => {
      const pending = pendingUsageById(button.dataset.deletePendingUsage);
      if (!pending) {
        alert("대기 기록을 찾을 수 없습니다. 화면을 새로고침해 주세요.");
        return;
      }
      if (!confirm("이 임시저장 대기 기록을 삭제할까요? 기존 사용내역과 재고에는 영향이 없습니다.")) return;
      try {
        await deleteDoc(doc(db, "pendingUsages", pending.id));
        // 입력 중인 사용입력 보호로 전체 재렌더가 연기되어도 삭제가 바로 보이도록,
        // 로컬 목록에서 제거하고 해당 카드만 화면에서 걷어낸다.
        pendingUsages = pendingUsages.filter((item) => !sameId(item.id, pending.id));
        const pendingCard = button.closest(".pending-usage-card");
        const pendingDetails = button.closest(".pending-usage-details");
        pendingCard?.remove();
        if (pendingDetails) {
          const remainingCards = pendingDetails.querySelectorAll(".pending-usage-card").length;
          if (remainingCards === 0) {
            pendingDetails.remove();
          } else {
            const badge = pendingDetails.querySelector(".use-draft-status");
            if (badge) badge.textContent = `${remainingCards}건`;
          }
        }
        if (sameId(loadedPendingUsageId, pending.id)) {
          loadedPendingUsageId = "";
          useDraftSnapshot = null;
          useDraftDirty = false;
          if (useDraftPanel) useDraftPanel.hidden = true;
        }
        saveDoneToast("임시저장 대기 기록을 삭제했습니다.");
      } catch (error) {
        console.error(error);
        saveErrorToast(`대기 기록 삭제 실패: ${error.message}`);
        alert(`대기 기록 삭제에 실패했습니다: ${error.message}`);
      }
    });
  });
  form.addEventListener("input", (event) => {
    markUseEntryDirty();
    markUseDraftDirty(event);
  }, true);
  form.addEventListener("change", (event) => {
    markUseEntryDirty();
    markUseDraftDirty(event);
  }, true);
  saveUseDraftButton?.addEventListener("click", async () => {
    const snapshot = collectUseDraftSnapshot();
    if (!snapshot) return;
    const unlinked = snapshot.prescriptionChecks.filter(x => x.checked && !x.matchedProductId);
    if (unlinked.length && !confirm(`재고가 차감되지 않는 확인 항목 ${unlinked.length}종이 있습니다: ${unlinked.map(x=>x.name).join(", ")}. 확인 기록만 저장하고 진행할까요?`)) return;
    setButtonBusy(saveUseDraftButton, true, "임시저장 중...");
    showSaveToast("임시저장 중입니다...", "saving", { hold: true });
    try {
      const saved = await savePendingUsageDraft(snapshot);
      if (!saved) return;
      useDraftSnapshot = {
        ...snapshot,
        enteredBy: saved.draftSavedBy || snapshot.enteredBy,
        enteredAt: saved.updatedAt || saved.createdAt || snapshot.enteredAt,
        implantDraftPayload: saved.implantDrafts || []
      };
      useDraftDirty = false;
      useEntryDirty = true;
      saveUseEntryPatientAutosave();
      renderUseDraftPanel();
      useDraftPanel?.scrollIntoView({ behavior: "smooth", block: "center" });
      saveDoneToast("임시저장 완료 · 스크럽 확인 대기");
    } catch (error) {
      console.error(error);
      suppressPendingUsagesRender = false;
      saveErrorToast(`임시저장 실패: ${error.message}`);
      alert(`임시저장에 실패했습니다: ${error.message}`);
    } finally {
      setButtonBusy(saveUseDraftButton, false);
      renderUseDraftPanel();
    }
  });
  editUseDraftButton?.addEventListener("click", () => {
    if (!useDraftSnapshot) return;
    useDraftDirty = true;
    renderUseDraftPanel();
    form.scrollIntoView({ behavior: "smooth", block: "start" });
    saveDoneToast("수정 후 임시저장을 다시 눌러 주세요.");
  });
  cancelUseDraftButton?.addEventListener("click", async () => {
    if (!confirm("임시저장을 취소할까요? 입력 내용은 화면에 남아 있습니다.")) return;
    if (loadedPendingUsageId && db) {
      try {
        await deleteDoc(doc(db, "pendingUsages", loadedPendingUsageId));
        loadedPendingUsageId = "";
      } catch (error) {
        console.error(error);
        saveErrorToast(`임시저장 취소 실패: ${error.message}`);
        return;
      }
    }
    useDraftSnapshot = null;
    useDraftDirty = false;
    if (useDraftPanel) useDraftPanel.hidden = true;
    if (saveUseDraftButton) saveUseDraftButton.textContent = "확인 대기로 저장";
    saveDoneToast("임시저장을 취소했습니다.");
  });
  const showProductSearchModal = () => {
    productSearchModal.hidden = false;
    renderProductSearchResults();
    setTimeout(() => productSearch?.focus(), 30);
  };
  const hideProductSearchModal = () => {
    productSearchModal.hidden = true;
  };
  openProductSearch?.addEventListener("click", showProductSearchModal);
  closeProductSearch?.addEventListener("click", hideProductSearchModal);
  productSearchModal?.addEventListener("click", (event) => {
    if (event.target === productSearchModal) hideProductSearchModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && productSearchModal && !productSearchModal.hidden) hideProductSearchModal();
  }, { once: false });
  productSearch.addEventListener("input", renderProductSearchResults);
  openCommonImplantGallery?.addEventListener("click", () => commonImplantGallery?.click());
  openCommonImplantCamera?.addEventListener("click", () => commonImplantCamera?.click());
  [commonImplantGallery, commonImplantCamera].forEach((input) => {
    input?.addEventListener("change", () => {
      addCommonImplantPhotos(Array.from(input.files || []));
      input.value = "";
      if (implantEnabled && !implantEnabled.checked) implantEnabled.checked = true;
      if (implantPanel) implantPanel.hidden = false;
      if (!implantDrafts.length) addImplantDraft();
      markUseEntryDirty();
      renderImplantDrafts();
    });
  });
  commonImplantPhotoList?.addEventListener("click", (event) => {
    const preview = event.target.closest("[data-preview-common-implant-photo]");
    if (preview) {
      const photo = findCommonImplantPhoto(preview.dataset.previewCommonImplantPhoto);
      if (photo) {
        activeImplantEditPair = "";
        const image = document.getElementById("implantPhotoModalImage");
        hideImplantPhotoEditTools();
        if (image) image.style.transform = "";
        showImplantPhotoModal(implantPhotoViewSrc(photo));
      }
      return;
    }
    const remove = event.target.closest("[data-remove-common-implant-photo]");
    if (remove) {
      if (removeCommonImplantPhotoById(commonImplantPhotos, remove.dataset.removeCommonImplantPhoto)) {
        markUseEntryDirty();
        renderCommonImplantPhotos();
        renderImplantDrafts();
      }
    }
  });
  implantEnabled?.addEventListener("change", () => {
    implantPanel.hidden = !implantEnabled.checked;
    if (implantEnabled.checked && !implantDrafts.length) addImplantDraft();
    markUseEntryDirty();
  });
  addImplantVendorEntry?.addEventListener("click", () => {
    addImplantDraft();
    markUseEntryDirty();
  });
  implantEntriesWrap?.addEventListener("input", (event) => {
    updateImplantDraftFromInput(event.target);
    markUseEntryDirty();
  });
  implantEntriesWrap?.addEventListener("change", async (event) => {
    const target = event.target;
    updateImplantDraftFromInput(target);
    markUseEntryDirty();
    if (target.matches("[data-implant-photo-input], [data-implant-camera-input]")) {
      const draft = implantDraftById(target.dataset.implantPhotoInput || target.dataset.implantCameraInput);
      if (!draft) return;
      addImplantDraftPhotosFromFiles(draft, Array.from(target.files || []));
      target.value = "";
      renderImplantDrafts();
    }
  });
  implantEntriesWrap?.addEventListener("click", async (event) => {
    const galleryButton = event.target.closest("[data-open-implant-gallery]");
    if (galleryButton) {
      implantEntriesWrap.querySelector(`[data-implant-photo-input="${galleryButton.dataset.openImplantGallery}"]`)?.click();
      return;
    }
    const cameraButton = event.target.closest("[data-open-implant-camera]");
    if (cameraButton) {
      implantEntriesWrap.querySelector(`[data-implant-camera-input="${cameraButton.dataset.openImplantCamera}"]`)?.click();
      return;
    }
    const useCommon = event.target.closest("[data-use-common-implant-photo]");
    if (useCommon) {
      const draft = implantDraftById(useCommon.dataset.useCommonImplantPhoto);
      if (!draft || !commonImplantPhotos.length) return;
      const addedPhotos = commonImplantPhotos.map(cloneCommonImplantPhoto);
      draft.photos.push(...addedPhotos);
      markUseEntryDirty();
      renderImplantDrafts();
      if (addedPhotos.length === 1) {
        await openImplantPhotoEditor(`${draft.id}::${addedPhotos[0].id}`);
      }
      return;
    }
    const removeDraft = event.target.closest("[data-remove-implant-draft]");
    if (removeDraft) {
      if (removeImplantDraftById(implantDrafts, removeDraft.dataset.removeImplantDraft)) {
        markUseEntryDirty();
        renderImplantDrafts();
      }
      return;
    }
    const previewButton = event.target.closest("[data-preview-implant-photo]");
    if (previewButton) {
      const { photo } = parseImplantPair(previewButton.dataset.previewImplantPhoto);
      activeImplantEditPair = "";
      const image = document.getElementById("implantPhotoModalImage");
      hideImplantPhotoEditTools();
      if (image) image.style.transform = "";
      if (photo) {
        showImplantPhotoModal(implantPhotoViewSrc(photo));
        document.getElementById("implantPhotoModalImage")?.classList.toggle("cropped", Boolean(photo.cropped));
      }
      return;
    }
    const editButton = event.target.closest("[data-edit-implant-photo]");
    if (editButton) {
      await openImplantPhotoEditor(editButton.dataset.editImplantPhoto);
      return;
    }
    const rotateButton = event.target.closest("[data-rotate-implant-photo]");
    if (rotateButton) {
      const { photo } = parseImplantPair(rotateButton.dataset.rotateImplantPhoto);
      if (photo) {
        photo.rotation = ((photo.rotation || 0) + 90) % 360;
        clearEditedImplantPreview(photo);
        markUseEntryDirty();
        renderImplantDrafts();
      }
      return;
    }
    const removePhoto = event.target.closest("[data-remove-implant-photo]");
    if (removePhoto) {
      const { draft, photo } = parseImplantPair(removePhoto.dataset.removeImplantPhoto);
      if (draft && photo) {
        URL.revokeObjectURL(photo.preview);
        draft.photos = draft.photos.filter((item) => item.id !== photo.id);
        markUseEntryDirty();
        renderImplantDrafts();
      }
      return;
    }
    const moveUp = event.target.closest("[data-move-implant-photo-up]");
    const moveDown = event.target.closest("[data-move-implant-photo-down]");
    if (moveUp || moveDown) {
      const pair = moveUp?.dataset.moveImplantPhotoUp || moveDown?.dataset.moveImplantPhotoDown;
      const { draft, photo } = parseImplantPair(pair);
      if (!draft || !photo) return;
      const index = draft.photos.findIndex((item) => item.id === photo.id);
      const nextIndex = moveUp ? index - 1 : index + 1;
      if (nextIndex < 0 || nextIndex >= draft.photos.length) return;
      [draft.photos[index], draft.photos[nextIndex]] = [draft.photos[nextIndex], draft.photos[index]];
      markUseEntryDirty();
      renderImplantDrafts();
    }
  });
  document.getElementById("closeImplantPhotoModal")?.addEventListener("click", hideImplantPhotoModal);
  document.getElementById("implantPhotoModal")?.addEventListener("click", (event) => {
    if (event.target.id === "implantPhotoModal") hideImplantPhotoModal();
  });
  document.getElementById("implantModalRotate")?.addEventListener("click", async () => {
    const { photo } = parseImplantPair(activeImplantEditPair);
    if (!photo) return;
    photo.rotation = ((photo.rotation || 0) + 90) % 360;
    clearEditedImplantPreview(photo);
    markUseEntryDirty();
    refreshImplantPhotoEditor();
    renderImplantDrafts();
    refreshImplantPhotoEditor();
    await enableImplantCropFrame(photo);
  });
  document.getElementById("implantModalCrop")?.addEventListener("click", async () => {
    const { photo } = parseImplantPair(activeImplantEditPair);
    if (!photo && !activeImplantCropPhoto) return;
    const { frame } = implantCropElements();
    if (frame && !frame.hidden && (photo || activeImplantCropPhoto)) {
      const targetPhoto = photo || activeImplantCropPhoto;
      targetPhoto.cropRect = null;
      positionImplantCropFrame(targetPhoto);
    } else {
      await enableImplantCropFrame(photo || activeImplantCropPhoto);
    }
  });
  document.getElementById("implantModalDone")?.addEventListener("click", async () => {
    const { frame } = implantCropElements();
    if (activeImplantCropPhoto && frame && !frame.hidden) await applyActiveImplantCrop();
    activeImplantEditPair = "";
    hideImplantPhotoModal();
  });
  renderCommonImplantPhotos();
  renderProductSearchResults();
  filterUseOptions();
  document.getElementById("useForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = event.submitter || event.currentTarget.querySelector("button[type='submit']");
    if (!useDraftSnapshot) {
      alert("먼저 임시저장을 눌러 스크럽 확인 대기 상태로 만들어 주세요.");
      return;
    }
    if (useDraftDirty) {
      alert("임시저장 후 입력 내용이 수정되었습니다. 임시저장 갱신 후 최종저장해 주세요.");
      return;
    }
    const restrictActive = isRestrictOn();
    const useItems = (useDraftSnapshot.useItems || []).map((item) => ({
      productId: item.productId,
      qty: Math.max(1, num(item.qty))
    }));
    const implantDraftPayload = useDraftSnapshot.implantDraftPayload || [];
    const usageDate = useDraftSnapshot.date || selectedUseDate();
    const finalCaseRoom = String(useDraftSnapshot.caseRoom || caseRoomInput?.value || "").trim();
    const finalCaseOrder = String(useDraftSnapshot.caseOrder || caseOrderInput?.value || "").trim();
    const caseMessage = caseNumberValidationMessage(finalCaseRoom, finalCaseOrder);
    if (caseMessage) {
      alert(caseMessage);
      (finalCaseRoom ? caseOrderInput : caseRoomInput)?.focus();
      return;
    }
    if (usageDate !== today() && !confirm(`${usageDate} 사용분으로 저장합니다. 계속할까요?`)) {
      return;
    }
    const productIds = useItems.flatMap((item) => Array.from({ length: item.qty }, () => item.productId));
    const uniqueProductIds = useItems.map((item) => item.productId);
    const selectedNonpayIds = uniqueProductIds.filter((id) => productCategory(productById(id)?.category) === "비급여");
    if (restrictActive && selectedNonpayIds.length && !confirm("비급여 제한으로 설정된 수술입니다. 그래도 비급여를 사용할까요?")) {
      return;
    }
    const validationMessage = useDraftValidationMessage(useItems, implantDraftPayload, useDraftSnapshot.prescriptionChecks || []);
    if (validationMessage) {
      alert(validationMessage);
      return;
    }
    const duplicatePatientWarning = sameDayPatientUsageWarning({ usageDate, caseRoom: finalCaseRoom, caseOrder: finalCaseOrder });
    if (duplicatePatientWarning && !confirm(duplicatePatientWarning)) {
      return;
    }
    setButtonBusy(submitButton, true, "저장 중...");
    const finalSavedAt = new Date().toISOString();
    const usageRecord = buildFinalUsageRecord({
      caseRoom: finalCaseRoom,
      caseOrder: finalCaseOrder,
      doctorId: useDraftSnapshot.doctorId || document.getElementById("useDoctor").value,
      surgeryId: useDraftSnapshot.surgeryId || document.getElementById("useSurgery").value,
      surgeryDetail: useDraftSnapshot.surgeryDetail || surgeryDetailInput?.value?.trim() || "",
      productIds,
      usageDate,
      finalSavedAt,
      draftSnapshot: useDraftSnapshot,
      finalSavedBy: draftUserText(),
      prescriptionPatternId: useDraftSnapshot.prescriptionPatternId || "",
      prescriptionChecks: useDraftSnapshot.prescriptionChecks || [],
      auditFields: auditCreateFields()
    });
    usageRecord.id = loadedPendingUsageId ? `pending:${loadedPendingUsageId}` : usageRecord.id;
    const saved = await saveState("사용내역 저장 완료", {
      apply: (s) => {
        if (s.usages.some(u => u.id === usageRecord.id)) throw new Error('이미 최종 저장된 임시저장입니다. 사용내역에서 확인해 주세요.');
        useItems.forEach(item => {
          const p = s.products.find(p => p.id === item.productId);
          if (!p || p.active === false) throw new Error('사용 제품이 삭제되었습니다. 임시저장을 다시 확인해 주세요.');
          if (!isVendorManagedProduct(p) && !isUnconfirmedStock(p) && Number(p.stock) < item.qty) throw new Error(`${p.name}: 다른 저장으로 재고가 변경되었습니다. 현재고를 확인해 주세요.`);
        });
        s.usages.push(usageRecord);
      },
      savingMessage: "사용내역 저장 중입니다...",
      doneMessage: implantDraftPayload.length ? "사용내역 저장 완료 · 사진 업로드 준비" : "사용내역 저장 완료"
    });
    if (!saved) {
      // 저장 실패: saveState가 서버 상태로 원복(재고·usages 포함)했다.
      // 임시저장 대기 문서와 자동저장을 그대로 남겨 스크럽이 재시도할 수 있게 한다.
      alert("사용내역 저장에 실패했습니다. 기록은 임시저장(스크럽 확인 대기)에 남아 있으니 잠시 후 다시 최종저장해 주세요.");
      setButtonBusy(submitButton, false);
      return;
    }
    resetUseEntryProtection();
    currentView = "edit";
    pendingEditUsageId = usageRecord.id || "";
    render();
    if (implantDraftPayload.length) {
      try {
        await createImplantRecordFromUsage(usageRecord, implantDraftPayload, {
          deferPhotoUpload: true
        });
        saveDoneToast("사용내역과 임플란트 장부 저장 완료");
        setStatus("사용내역 및 임플란트 기록 저장 완료", "ok");
      } catch (error) {
        console.error(error);
        saveErrorToast(`임플란트 기록 저장 실패: ${error.message}`);
        alert(`사용내역은 저장됐지만 임플란트 기록 저장에 실패했습니다: ${error.message}`);
      }
    }
    if (loadedPendingUsageId && db) {
      try {
        await deleteDoc(doc(db, "pendingUsages", loadedPendingUsageId));
        pendingUsages = pendingUsages.filter((item) => !sameId(item.id, loadedPendingUsageId));
        loadedPendingUsageId = "";
      } catch (error) {
        console.error(error);
        saveErrorToast(`임시저장 대기 정리 실패: ${error.message}`);
      }
    }
    setButtonBusy(submitButton, false);
  });
};

const inDateRange = (date, start, end) => {
  if (!date) return false;
  if (start && date < start) return false;
  if (end && date > end) return false;
  return true;
};

const productUsageSort = (category) => (a, b) => {
  const normalizedCategory = productCategory(category);
  if (normalizedCategory === "인체조직") {
    return alphaFirstCompare(a.company || "업체 없음", b.company || "업체 없음") ||
      alphaFirstCompare(a.name, b.name);
  }
  if (normalizedCategory === "ANCHOR") {
    return alphaFirstCompare(a.company || "업체 없음", b.company || "업체 없음") ||
      alphaFirstCompare(a.subcategory || "분류 없음", b.subcategory || "분류 없음") ||
      alphaFirstCompare(a.name, b.name);
  }
  return alphaFirstCompare(a.name, b.name);
};

const stockStatusClass = (product) => {
  if (isVendorManagedProduct(product) || isUnconfirmedStock(product)) return "stock-ok";
  const stock = num(product?.stock);
  const warning = num(product?.warningStock);
  if (stock <= warning) return "stock-danger";
  if (warning > 0 && stock <= warning * 2) return "stock-warn";
  return "stock-ok";
};

let historyModule = null;
const getHistoryModule = () => {
  if (!window.createHistoryModule) throw new Error("사용내역 모듈을 불러오지 못했습니다.");
  if (!historyModule) {
    historyModule = window.createHistoryModule({
      getState: () => state,
      getApp: () => app,
      setCurrentView: (view) => { currentView = view; },
      setPendingEditUsageId: (id) => { pendingEditUsageId = id; },
      render,
      byName,
      escapeHtml,
      normalizedName,
      inDateRange,
      receiptDateValue,
      receiptStockDelta,
      sameId,
      parseSeedProducts,
      productKey,
      productLooseKey,
      alphaFirstCompare,
      productCategories: PRODUCT_CATEGORIES,
      productCategory,
      productUsageSort,
      stockStatusClass,
      isVendorManagedProduct,
      num,
      patientDisplayName,
      auditMetaHtml,
      formatDateTime,
      productCategoryLabel,
      downloadExcel,
      departmentById,
      surgeryById,
      productById,
      patientIdText,
      auditUserText,
      auditTimeText,
      today,
      inferSurgeryDepartment,
      getImplantRecords: () => implantRecords,
      implantRecordDate,
      implantPatientNoText,
      canEditUsage,
      canModifyUsageRecord,
      canDeleteUsageRecord,
      deleteUsageRecord
    });
  }
  return historyModule;
};

const renderHistory = () => getHistoryModule().renderHistory();
const bindHistory = () => getHistoryModule().bindHistory();

const usageItem = (usage, options = {}) => getHistoryModule().usageItem(usage, options);

const zipFiles = (files) => window.ORInventoryExportUtils.zipFiles(files);
const xlsxWorkbook = (headers, rows) => window.ORInventoryExportUtils.xlsxWorkbook(headers, rows);
const downloadExcel = (filename, headers, rows) => window.ORInventoryExportUtils.downloadExcel(filename, headers, rows);

const exportReceiptHistory = (start = "", end = "", query = "", type = "") => {
  const rows = filteredReceipts(start, end, query, type)
    .map((receipt) => {
      const product = productById(receipt.productId);
      const usage = receipt.usageId ? state.usages.find((item) => item.id === receipt.usageId) : null;
      return [
        receiptDateValue(receipt),
        auditTimeText(receipt),
        auditUserText(receipt),
        receiptTypeLabel(receipt),
        productCategoryLabel(product?.category || receipt.category || ""),
        receiptProductName(receipt),
        product?.company || receipt.company || "",
        product?.subcategory || receipt.subcategory || "",
        receipt.caseNo || caseLabel(usage) || "",
        receipt.usageDate || usage?.date || "",
        receipt.type === "landing" ? landingReceiptLineSummary(receipt) : "",
        receipt.loanDepartment || "",
        num(receipt.qty),
        receipt.memo || "",
        receipt.updatedByName || receipt.updatedBy?.name || "",
        receipt.updatedAt ? formatDateTime(receipt.updatedAt) : ""
      ];
    });
  downloadExcel(
    `${type === "landing" ? "랜딩" : type === "loan" ? "타부서대여" : "비급여"}_입고내역.xlsx`,
    ["날짜", "입력시각", "입력자", "구분", "제품군", "제품명", "업체명", "세부분류", "케이스", "사용일", "랜딩표시", "대여부서", "수량", "메모", "수정자", "수정시각"],
    rows
  );
};

const deleteImplantRecordsForUsage = async (usageId) => {
  const linkedRecords = implantRecords.filter((record) => sameId(record.usageId, usageId));
  if (!linkedRecords.length) return 0;
  if (!deleteDoc) throw new Error("Firestore delete is not ready.");
  await Promise.all(linkedRecords.map((record) => deleteDoc(doc(db, "implantRecords", record.id))));
  implantRecords = implantRecords.filter((record) => !sameId(record.usageId, usageId));
  return linkedRecords.length;
};

const deleteUsageRecord = async (usageId, { onSuccess } = {}) => {
  const usage = state.usages.find((item) => String(item.id) === String(usageId));
  if (!usage) return false;
  if (!canDeleteUsageRecord(usage)) {
    alert(usagePastLockMessage(usage) || "사용내역 삭제는 관리자와 책임사용자만 가능합니다.");
    return false;
  }
  // 이 사용내역으로 확인된 랜딩 입고가 있으면 함께 취소해야 재고가 사용 전 상태로 돌아간다.
  // (사용 −1과 랜딩 입고 +1은 상쇄 관계라, 사용만 지우면 재고가 실물보다 부풀어진다.)
  const linkedLandingReceipts = state.receipts.filter((receipt) =>
    receipt.type === "landing" && sameId(receipt.usageId, usageId));
  const confirmMessage = linkedLandingReceipts.length
    ? "이미 랜딩 입고 확인된 사용내역입니다.\n삭제하면 연결된 랜딩 입고도 '랜딩 취소'로 전환되어 재고가 사용 전 상태로 복구됩니다. 계속할까요?"
    : "사용내역을 삭제하고 재고를 복구할까요?";
  if (!confirm(confirmMessage)) return false;
  usage.productIds.forEach((id) => {
    const product = productById(id);
    if (product && !isVendorManagedProduct(product)) product.stock = num(product.stock) + 1;
  });
  linkedLandingReceipts.forEach((receipt) => {
    const product = productById(receipt.productId);
    if (product && !isVendorManagedProduct(product)) {
      product.stock = Math.max(0, num(product.stock) - Math.max(0, num(receipt.qty)));
    }
  });
  const deletedUsageId = usage.id;
  const applyUsageDelete = (s) => {
    s.usages = s.usages.filter((item) => String(item.id) !== String(deletedUsageId));
    // 연결된 랜딩 입고를 취소 처리(receiptStockDelta가 0으로 계산)해 재고 수식과 정합을 맞춘다.
    s.receipts = (s.receipts || []).map((receipt) =>
      receipt.type === "landing" && sameId(receipt.usageId, deletedUsageId)
        ? { ...receipt, type: "landingCancelled" }
        : receipt);
  };
  if(usage.source==='ocs-paste' && storageMeta){
    const deleted=await saveState('사용내역·장부 삭제 완료 · 재고 복구', {requireTransaction:true,
      apply:(target,remote)=>{const latest=remote.usages.find(u=>u.id===usage.id);if(!window.ORStorageV2.equal(latest,usage))throw Error('사용내역이 변경되었습니다. 다시 확인해 주세요.');applyUsageDelete(target);},
      prepareWrites:async tx=>{
        if(!implantRecordsLoaded)throw Error('장부 로딩이 완료된 후 다시 시도해 주세요.');
        const ids=[...new Set(['ocs_'+usage.id,...implantRecordsForUsage(usage.id).map(r=>r.id)])];
        const refs=ids.map(id=>doc(db,'implantRecords',id));const snaps=await Promise.all(refs.map(r=>tx.get(r)));
        for(const snap of snaps)if(snap.exists() && !canModifyImplantRecord(snap.data()))throw Error('장부 수정 권한을 확인해 주세요.');
        return ()=>snaps.forEach((snap,i)=>{if(snap.exists())tx.delete(refs[i]);});
      }});
    if(!deleted)return false;
    if(typeof onSuccess==='function')onSuccess();render();return true;
  }
  applyUsageDelete(state);
  await saveState("사용내역 삭제 완료 · 재고 복구", { apply: applyUsageDelete });
  try {
    await deleteImplantRecordsForUsage(usage.id);
  } catch (error) {
    console.error(error);
    alert(`사용내역은 삭제됐지만 연결된 임플란트 장부 삭제에 실패했습니다: ${error.message}`);
  }
  if (typeof onSuccess === "function") onSuccess();
  render();
  return true;
};

let backupResetModule = null;
const getBackupResetModule = () => {
  if (!window.createBackupResetModule) throw new Error("백업/초기화 모듈을 불러오지 못했습니다.");
  if (!backupResetModule) {
    backupResetModule = window.createBackupResetModule({
      getState: () => state,
      setState: (nextState) => { state = nextState; },
      getPendingUsages: () => pendingUsages,
      setPendingUsages: (items) => { pendingUsages = items; },
      getImplantRecords: () => implantRecords,
      setImplantRecords: (items) => { implantRecords = items; },
      getDb: () => db,
      getGetDocs: () => getDocs,
      getCollection: () => collection,
      getSetDoc: () => setDoc,
      getDoc: () => doc,
      getDeleteDoc: () => deleteDoc,
      getGetDoc: () => getDoc,
      getRunTransaction: () => runTransaction,
      getMainRef: () => ref,
      isSeparatedStorage: () => !!storageMeta,
      alphaFirstCompare,
      escapeHtml,
      currentAuditUser,
      today,
      render,
      saveState,
      num,
      auditUpdateFields,
      canManageSettings,
      savingToast,
      saveErrorToast,
      normalizeState,
      addSeedMasters,
      reconcileProductStocks,
      app
    });
  }
  return backupResetModule;
};

const renderBackup = () => getBackupResetModule().renderBackup();
const bindBackup = () => getBackupResetModule().bindBackup();

let roomCloseModule = null;
const getRoomCloseModule = () => {
  if (!window.createRoomCloseModule) throw new Error("방 마감 모듈을 불러오지 못했습니다.");
  if (!roomCloseModule) {
    roomCloseModule = window.createRoomCloseModule({
      getState: () => state,
      getApp: () => app,
      escapeHtml,
      num,
      today,
      uid,
      sameId,
      productCategory,
      productDisplaySort,
      productById,
      formatDateTime,
      auditCreateFields,
      auditUpdateFields,
      auditUserText,
      saveState,
      render,
      setButtonBusy,
      saveDoneToast,
      downloadExcel,
      CASE_ROOM_COUNT
    });
  }
  return roomCloseModule;
};
const renderRoomCloseHistoryCard = () => getRoomCloseModule().renderRoomCloseHistoryCard();
const bindRoomCloseHistory = () => getRoomCloseModule().bindRoomCloseHistory();

let morningCountModule = null;
const getMorningCountModule = () => {
  if (!window.createMorningCountModule) throw new Error("아침 실사 모듈을 불러오지 못했습니다.");
  if (!morningCountModule) {
    morningCountModule = window.createMorningCountModule({
      getState: () => state,
      setMorningCountDirty: (dirty) => { morningCountDirty = dirty; },
      escapeHtml,
      num,
      today,
      uid,
      sameId,
      productCategory,
      productCategoryLabel,
      productDisplaySort,
      productById,
      isVendorManagedProduct,
      formatDateTime,
      auditCreateFields,
      auditUpdateFields,
      auditUserText,
      currentAuditUser,
      saveState,
      render,
      setButtonBusy,
      downloadExcel,
      receiptDateValue,
      receiptStockDelta
    });
  }
  return morningCountModule;
};
const renderMorningCount = () => getMorningCountModule().renderMorningCount() + getPurchaseModule().renderCount();
const bindMorningCount = () => {getMorningCountModule().bindMorningCount();getPurchaseModule().bind();};

const subscribeImplantCollections = () => {
  if (!db || !collection || !onSnapshot) return;
  if (!implantVendorsUnsubscribe) {
    implantVendorsUnsubscribe = onSnapshot(collection(db, "implantVendors"), (snapshot) => {
      implantVendors = snapshot.docs.map((item) => ({ id: item.id, ...item.data() }));
      if (hydrated && currentView === "use") {
        renderOrDeferForUseEntry("임플란트 업체 정보가 갱신됐습니다. 입력 중인 사용입력을 보호하고 있습니다.");
      } else if (hydrated && (currentView === "edit" || (currentView === "settings" && currentSettingsView === "implantVendors"))) {
        render();
      }
    }, (error) => {
      console.error(error);
      // 구독 핸들을 정리해 다음 렌더에서 자동 재구독되게 한다.
      if (implantVendorsUnsubscribe) {
        implantVendorsUnsubscribe();
        implantVendorsUnsubscribe = null;
      }
      setStatus(`임플란트 업체 연결 오류: ${error.message}`, "error");
    });
  }
  if (!pendingUsagesUnsubscribe) {
    const pendingUsageQuery = query
      ? query(collection(db, "pendingUsages"), where("status", "==", "pending"))
      : collection(db, "pendingUsages");
    pendingUsagesUnsubscribe = onSnapshot(pendingUsageQuery, (snapshot) => {
      pendingUsages = snapshot.docs.map((item) => ({ id: item.id, ...item.data() }));
      if (hydrated && currentView === "use") {
        if (suppressPendingUsagesRender) {
          suppressPendingUsagesRender = false;
        } else {
          renderOrDeferForUseEntry("임시저장 대기목록이 갱신됐습니다. 입력 중인 사용입력을 보호하고 있습니다.");
        }
      }
    }, (error) => {
      console.error(error);
      // 구독 핸들을 정리해 다음 렌더에서 자동 재구독되게 한다.
      if (pendingUsagesUnsubscribe) {
        pendingUsagesUnsubscribe();
        pendingUsagesUnsubscribe = null;
      }
      setStatus(`임시저장 대기목록 연결 오류: ${error.message}`, "error");
    });
  }
};

const boot = async () => {
  try {
    const response = await fetch('/__/firebase/init.json', { cache:'no-store' });
    if (!response.ok) throw Error('인증 설정을 읽을 수 없습니다.');
    const config = await response.json();
    if (config.projectId !== 'nonpay-inventory') throw Error('인증 프로젝트를 확인해 주세요.');
    const firebaseApp = initializeApp(config);
    appAuth = authSdk.initializeAuth(firebaseApp, { persistence:authSdk.browserSessionPersistence });
    db = getFirestore(firebaseApp);
    if (getStorage) {
      storage = getStorage(firebaseApp, "gs://nonpay-inventory.firebasestorage.app");
      storageFallback = getStorage(firebaseApp, "gs://nonpay-inventory.appspot.com");
    }
    const verifiedUser = await verifySessionUser();
    if (!verifiedUser) return;
    ref = doc(db, "app", "main");
    storageV2 = window.ORStorageV2.create(storageSdk, db, {actor:currentAuditUser});
    subscribeImplantCollections();
    const snap = await getDocFromServer(ref);
    if (snap.exists()) {
      const loaded = await storageV2.read();
      storageMeta = loaded.meta;
      state = normalizeState(loaded.state);
    } else {
      await setDoc(ref, state);
    }
    // 운영 중 수정·삭제한 마스터를 다음 로그인에서 기본값으로 되돌리지 않는다.
    // 기본 자료는 app/main이 없는 최초 설치에만 넣는다.
    const addedSeedCount = snap.exists() ? 0 : addSeedMasters();
    const reconciledStockCount = reconcileProductStocks();
    durableState = window.ORStorageV2.clone(state);
    hydrated = true;
    setStatus("Firebase 연결됨", "ok");
    if (addedSeedCount > 0 || reconciledStockCount > 0) {
      await saveState("Firebase 연결됨 · 저장 완료");
    }
    render();
    unsubscribe = onSnapshot(ref, async (snapshot) => {
      if (!snapshot.exists() || saving) return;
      const incoming = snapshot.data();
      if (incoming.storageVersion === 2) {
        try {
          const loaded = await storageV2.read();
          if (saving || storageMeta?.generation === loaded.meta?.generation && storageMeta?.revision > loaded.meta?.revision) return;
          storageMeta = loaded.meta;
          state = normalizeState(loaded.state);
          durableState = window.ORStorageV2.clone(state);
          if (hydrated) renderOrDeferForUseEntry('Firebase 데이터가 갱신됐습니다. 입력 중인 내용을 보호하고 있습니다.');
        } catch (error) { setStatus(`분리 저장 자료 조회 실패: ${error.message}`, 'error'); }
        return;
      }
      if (storageMeta) { setStatus('저장 구조가 변경되었습니다. 새로고침이 필요합니다.', 'error'); return; }
      // 저장 직후 뒤늦게 도착하는, 방금 저장분이 반영되기 전의 과거 스냅샷을 무시한다
      // (랜딩 입고 확인 항목이 사라졌다 다시 나타나는 깜빡임 방지).
      // 기기 간 시계 오차로 다른 태블릿의 정상 갱신까지 계속 놓치지 않도록
      // 마지막 로컬 저장 후 15초 동안만 적용한다.
      if (Date.now() - lastLocalSaveAt < 15000 && String(incoming.updatedAt || "") < String(state.updatedAt || "")) return;
      state = normalizeState(incoming);
      durableState = window.ORStorageV2.clone(state);
      reconcileProductStocks();
      if (hydrated) renderOrDeferForUseEntry("Firebase 데이터가 갱신됐습니다. 입력 중인 사용입력을 보호하고 있습니다.");
    }, (error) => {
      console.error(error);
      setStatus(`Firebase 연결 오류: ${error.message}`, "error");
    });
  } catch (error) {
    if (!verifiedActor) return redirectToLogin("직원 인증이 필요합니다.");
    console.error(error);
    setStatus(`Firebase 연결 실패: ${error.message}`, "error");
  }
};

window.addEventListener("beforeunload", (event) => {
  if (ocsModule?.isDirty() || storageAdminModule?.isDirty()) { event.preventDefault(); event.returnValue = ''; }
  if (unsubscribe) unsubscribe();
  if (implantRecordsUnsubscribe) implantRecordsUnsubscribe();
  if (implantVendorsUnsubscribe) implantVendorsUnsubscribe();
  if (pendingUsagesUnsubscribe) pendingUsagesUnsubscribe();
});

const loadFirebaseAndBoot = async () => {
  try {
    setStatus("Firebase 모듈 불러오는 중", "ok");
    const appModule = await import("https://www.gstatic.com/firebasejs/10.12.5/firebase-app.js");
    const firestoreModule = await import("https://www.gstatic.com/firebasejs/10.12.5/firebase-firestore.js");
    const storageModule = await import("https://www.gstatic.com/firebasejs/10.12.5/firebase-storage.js");
    initializeApp = appModule.initializeApp;
    getFirestore = firestoreModule.getFirestore;
    doc = firestoreModule.doc;
    getDoc = firestoreModule.getDoc;
    getDocs = firestoreModule.getDocs;
    setDoc = firestoreModule.setDoc;
    deleteDoc = firestoreModule.deleteDoc;
    runTransaction = firestoreModule.runTransaction;
    onSnapshot = firestoreModule.onSnapshot;
    getDocFromServer = firestoreModule.getDocFromServer;
    storageSdk = firestoreModule;
    authSdk = await import('https://www.gstatic.com/firebasejs/10.12.5/firebase-auth.js');
    collection = firestoreModule.collection;
    query = firestoreModule.query;
    where = firestoreModule.where;
    getStorage = storageModule.getStorage;
    storageRef = storageModule.ref;
    uploadBytes = storageModule.uploadBytes;
    getDownloadURL = storageModule.getDownloadURL;
    await boot();
  } catch (error) {
    console.error(error);
    setStatus(`Firebase 모듈 로딩 실패: ${error.message}`, "error");
  }
};

setInterval(() => {
  const nextDate = today();
  if (nextDate !== renderedDate) {
    renderOrDeferForUseEntry("날짜가 바뀌었지만 입력 중인 사용입력을 보호하고 있습니다.");
  } else {
    const pageDate = document.querySelector(".page-user span");
    if (pageDate) pageDate.textContent = nextDate;
  }
}, 30000);

loadFirebaseAndBoot();
