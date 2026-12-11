// OCS 원문은 메모리에서만 해석한다. 저장 대상은 허용한 코드·명칭·수량 필드뿐이다.
(() => {
  const clone = value => JSON.parse(JSON.stringify(value));
  const number = value => /^\d+(?:\.\d+)?$/.test(String(value).trim()) ? Number(value) : null;
  const canonical = value => JSON.stringify(value, (_key, item) => item && !Array.isArray(item) && typeof item === 'object' ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
  const selectionIds = c => c?.linkPolicy==='select' ? c.selectionProductIds||[] : [];
  const protectedLink = c => ['select','hold','ledger-pending','ledger-direct','ledger-select','usage-only','direct'].includes(c?.linkPolicy);
  const multiRow = row => ['packs','selection'].includes(row?.mode);
  const chosenItems = row => row.mode === 'packs' ? row.packItems : row.selectedItems;
  const supportedProduct = p => p && p.active !== false && ['비급여', 'PURCHASE', '약물'].includes(p.category);
  const isPackOrder = row => /마취\s*시간/.test(row.name || '') && /수술\s*팩/.test(row.name || '');
  const packCodes = new Set([
    'H3000013', 'H3000066', 'H3000067', 'H3000065', 'H4000556',
    'H3000074', 'H3000073', 'H3000062', 'H3000068', 'H3000021'
  ]);
  const surgicalPackProduct = product => supportedProduct(product) && (
    packCodes.has(product.orderCode) ||
    /수술\s*팩|(?:^|[^a-z0-9])pack(?:$|[^a-z])|힙용|핸드용|무릎용|개복용|갑상선용|양측하지용/i.test([product.name, product.purchaseName].join(' '))
  );
  const rowProductIds = row => {
    if (multiRow(row)) {
      const label = row.mode === 'packs' ? '수술팩' : '제품';
      const items = chosenItems(row);
      if (row.mode === 'packs' && !isPackOrder(row) || !Array.isArray(items) || items.length > 100) throw Error(label + ' 선택 목록을 확인해 주세요.');
      const ids = [];
      for (const item of items) {
        if (!item?.productId || !Number.isSafeInteger(item.qty) || item.qty < 1 || item.qty > 10000) throw Error(label + ' 종류와 사용 개수(1~10000)를 확인해 주세요.');
        if (ids.length + item.qty > 20000) throw Error('한 케이스의 수량이 너무 큽니다. 단위를 확인해 주세요.');
        ids.push(...Array(item.qty).fill(item.productId));
      }
      return ids;
    }
    return row.mode === 'linked' ? Array(row.qty).fill(row.productId) : [];
  };
  const surgeryName = value => {
    const name=String(value || '').trim();
    if (name.length>200 || /[\t\r\n]/.test(name)) throw Error('수술명만 한 줄로 복사해 주세요. 최대 200자까지 입력할 수 있습니다.');
    return name;
  };
  // 맨 앞의 방-순서만 인식한다. L4-5 같은 수술 부위 표기는 건드리지 않는다.
  const surgeryCase = value => {
    const name=surgeryName(value);
    const match=name.match(/^(\d+)\s*[-–－]\s*(\d+)(?=\s|[:：.]|$)\s*[:：.]?\s*/);
    if (!match) return {name};
    const caseRoom=Number(match[1]),caseOrder=Number(match[2]);
    if (caseRoom<1 || caseRoom>10 || caseOrder<1 || caseOrder>99) throw Error('수술명 앞 번호를 확인해 주세요. 수술실은 1~10, 순서는 1~99입니다.');
    return {name:name.slice(match[0].length),caseRoom,caseOrder};
  };
  // 수술팩은 제외하지 않는다. 확인된 비용 명칭만 제외하며 실제 버/쏘 제품은 유지한다.
  const isServiceOrder = row => {
    const name=String(row.name || '').replace(/\s+/g,' ').trim();
    if (/수술팩/.test(name)) return false;
    return (row.code==='LZB4136' && /^Ordinary culture,Antibiotic sensitivity\(Wound\)$/i.test(name))
      || (row.code==='LZB4101' && /^외주\) Gram stain$/i.test(name))
      || /(?:사용료|이용료|수술료|행위료)$/.test(name)
      || /수술.*(?:사용하는|사용한).*치료재료 비용/.test(name)
      || /^복강경하 수술-복강경을 사용한 경우$/.test(name)
      || /^조직병리검사(?:\s|\[)/.test(name)
      || /BURR\s*[,·/]\s*SAW.*절삭기류/i.test(name);
  };
  function parse(text) {
    if (!text.trim() || text.length > 500000) throw Error('복사 내용을 확인해 주세요. 한 번에 한 케이스만 붙여넣어 주세요.');
    const records = [];
    for (const line of text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n')) {
      if (!line.trim()) continue;
      const columns = line.split('\t');
      // OCS 마지막 빈 입력 행: X와 기본값만 있고 처방코드/명칭이 없다.
      // 다른 X 행은 임의로 버리지 않는다.
      const emptyDefaults={0:'X',7:'1',8:'1',9:'1',11:'N',24:'C1'};
      if (columns.length===103 && columns[0]==='X' && columns.every((value,index)=>value.trim()===(emptyDefaults[index]||''))) continue;
      // 상태가 다른 행도 버리지 않고 아래에서 중단한다. 설명 칸의 줄바꿈만 이어 붙인다.
      if (columns[0] === 'A' && columns.length >= 10) records.push(columns);
      else if (records.length && records.at(-1).length < 103) {
        records.at(-1)[records.at(-1).length - 1] += '\n' + columns.shift();
        records.at(-1).push(...columns);
      } else throw Error('알 수 없는 행이 있습니다. OCS에서 처방 전체 행을 다시 복사해 주세요.');
    }
    const rows = [];
    let excludedCount = 0;
    let excludedServiceCount = 0;
    let section = "";
    for (const c of records) {
      if (c.length !== 103) throw Error(`복사된 ${records.indexOf(c)+1}번째 행의 열 구조가 다릅니다. 전체 행을 다시 복사해 주세요.`);
      if (!['처방', '조제', '접수', '출력'].includes(c[1])) throw Error(`복사된 ${records.indexOf(c)+1}번째 행의 처방 상태를 확인할 수 없습니다. 취소·중지 여부를 확인해 주세요.`);
      const deletedName = /^\s*D\/C:1\]\s*/.test(c[4]);
      const deletedFlag = c[14].trim() === 'D';
      if (deletedName !== deletedFlag || (/D\/C/i.test(c[4]) && !deletedName)) throw Error('삭제 표식이 일치하지 않습니다. OCS에서 상태를 확인해 주세요.');
      const cancelled = deletedName && deletedFlag;
      if (cancelled) { excludedCount++; continue; }
      const code = c[3].trim(), name = c[4].replace(/^\s*(?:추가\]|D\/C:1\])\s*/, '').trim();
      // 사용자가 확인한 @ 코드는 구분 메모이며 재고 품목이 아니다.
      if (/^@[A-Z]*$/.test(code)) { section=name.slice(0,250); continue; }
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(code) || !name || name.length > 250 || /[\r\n]/.test(name)) throw Error('코드 또는 제품명 형식을 확인해 주세요.');
      if (isServiceOrder({code,name})) { excludedServiceCount++; continue; }
      const dose = number(c[7]), times = number(c[8]), days = number(c[9]);
      if ([dose, times, days].some(v => v === null || !Number.isFinite(v) || v <= 0 || v > 10000)) throw Error('수량·횟수·일수가 비어 있거나 해석할 수 없습니다.');
      rows.push({code, name, section, dose, times, days, cancelled, qty: cancelled ? 0 : times === 1 && days === 1 && Number.isInteger(dose) ? dose : null, mode:cancelled?'cancelled':'unresolved', productId:''});
    }
    if ((!rows.length && !excludedCount && !excludedServiceCount) || records.length > 201) throw Error('처방 1~200행을 한 케이스씩 입력해 주세요.');
    rows.excludedCount = excludedCount;
    rows.excludedServiceCount = excludedServiceCount;
    return rows;
  }
  function prepare(rows, catalog) {
    return rows.map(row => {
      if (row.cancelled || row.mode === 'cancelled') throw Error('삭제 항목은 등록할 수 없습니다. 다시 붙여넣어 주세요.');
      if (isPackOrder(row)) return {...row, mode:'packs', productId:'', packItems:[{productId:'', qty:1}]};
      const item = catalog.find(c => c.code === row.code);
      // 같은 코드라도 새 명칭이면 기존 연결을 무조건 적용하지 않는다.
      const known = item?.names?.includes(row.name);
      if (known && item.linkPolicy === 'ledger-select') return {...row, mode:'selection', productId:'', selectedItems:[{productId:'', qty:1}]};
      return {...row, mode:known ? item.mode || 'unresolved' : 'unresolved', productId:known ? item.productId || '' : ''};
    });
  }
  function apply(target, remote, request, permissions) {
    const {canEdit, canManage, canModify, actor, stockUnconfirmed} = permissions;
    if (!canEdit) throw Error('사용 기록 저장 권한이 없습니다.');
    const surgeryDetail=surgeryName(request.surgeryDetail) || 'OCS 수술 후 사용';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(request.date) || !Number.isInteger(Number(request.caseRoom)) || Number(request.caseRoom)<1 || Number(request.caseRoom)>10 || !Number.isInteger(Number(request.caseOrder)) || Number(request.caseOrder)<1 || Number(request.caseOrder)>99) throw Error('날짜와 케이스 번호를 확인해 주세요.');
    const previous = request.previous;
    const latest = (remote.usages || []).find(u => u.id === request.id);
    if (previous && (!latest || canonical(latest) !== canonical(previous))) throw Error('다른 사용자가 수정 또는 삭제했습니다. 최신 기록을 다시 불러와 주세요.');
    if (!previous && latest) throw Error('이미 저장된 요청입니다. 기존 기록을 확인해 주세요.');
    if (!canModify(previous || request)) throw Error('당일이 아닌 사용내역은 관리자만 저장·수정할 수 있습니다.');
    if ((remote.usages || []).some(u => u.id !== request.id && u.date === request.date && Number(u.caseRoom) === Number(request.caseRoom) && Number(u.caseOrder) === Number(request.caseOrder))) throw Error('같은 날짜·케이스 기록이 있습니다. 기존 기록을 수정해 주세요.');
    if (!request.rows.length || request.rows.length > 200) throw Error('처방 목록을 확인해 주세요.');
    const rows = request.rows.map(row => {
      if (row.cancelled || row.mode === 'cancelled' || /^\s*D\/C/i.test(row.name || '')) throw Error('삭제 항목은 저장할 수 없습니다.');
      if (row.mode === 'packs') {
        const ids = rowProductIds(row);
        for (const item of row.packItems) {
          if (!surgicalPackProduct(target.products.find(p => p.id === item.productId))) throw Error('선택한 수술팩이 삭제되었거나 수술팩 제품이 아닙니다. 다시 선택해 주세요.');
        }
        if (!row.code || !row.name) throw Error('코드와 명칭이 필요합니다.');
        return {
          code:row.code, name:row.name, section:String(row.section || '').slice(0,250),
          dose:row.dose, times:row.times, days:row.days, cancelled:false,
          qty:ids.length, mode:'packs', productId:'',
          packItems:row.packItems.map(item => ({productId:item.productId, qty:item.qty}))
        };
      }
      if (row.mode === 'selection') {
        const stored = (remote.ocsCatalog || []).find(c => c.code === row.code);
        if (!permissions.ledgerAtomic || stored?.linkPolicy !== 'ledger-select' || !stored.names.includes(row.name)) throw Error('확인된 세부 제품 연결과 업체 장부 동시 저장이 필요합니다.');
        const ids = rowProductIds(row);
        for (const item of row.selectedItems) {
          const product = target.products.find(p => p.id === item.productId);
          if (!stored.selectionProductIds?.includes(item.productId) || !product || product.active === false || !window.OROcsLedger?.needsLedger(product)) throw Error('선택한 제품이 확인 목록에서 제외되었거나 변경되었습니다. 다시 선택해 주세요.');
        }
        return {
          code:row.code, name:row.name, section:String(row.section || '').slice(0,250),
          dose:row.dose, times:row.times, days:row.days, cancelled:false,
          qty:ids.length, mode:'selection', productId:'',
          selectedItems:row.selectedItems.map(item => ({productId:item.productId, qty:item.qty}))
        };
      }
      if (!['linked','excluded','unresolved','cancelled'].includes(row.mode) || !Number.isSafeInteger(row.qty) || row.qty < 0 || row.qty > 10000) throw Error('사용 수량은 0~10000의 정수로 확인해 주세요.');
      if ((row.cancelled || row.mode==='cancelled') && (!row.cancelled || row.mode!=='cancelled' || row.qty!==0 || row.productId)) throw Error('OCS 삭제 행은 사용량에 포함할 수 없습니다.');
      if (!row.code || !row.name) throw Error('코드와 명칭이 필요합니다.');
      const stored = (remote.ocsCatalog || []).find(c => c.code === row.code);
      const expected = (request.catalogSnapshot || []).find(c => c.code === row.code);
      const linkKey = r => canonical({mode:r?.mode||'unresolved',productId:r?.productId||'',linkPolicy:r?.linkPolicy||'',selectionProductIds:r?.selectionProductIds||[]});
      if (!row.cancelled && request.catalogSnapshot && canManage && linkKey(stored)!==linkKey(expected) && linkKey(row)!==linkKey(stored)) throw Error('다른 사용자가 코드 연결을 변경했습니다. 최신 목록으로 다시 확인해 주세요.');
      if(protectedLink(stored)){
        if(!stored.names.includes(row.name) && row.mode!=='unresolved')throw Error('확인되지 않은 새 처방명입니다: '+row.code);
        if(selectionIds(stored).length){
          if(row.qty>0 && (row.mode!=='linked' || !selectionIds(stored).includes(row.productId)))throw Error(row.name+': 실제 사용한 제품을 선택해 주세요.');
          if(row.mode==='linked' && !selectionIds(stored).includes(row.productId))throw Error('확인된 선택 목록과 다른 제품입니다.');
        }else if(row.mode!==stored.mode || (row.productId||'')!==(stored.productId||'')){
          throw Error('확인된 연결 정책은 설정에서 변경해 주세요: '+row.code);
        }
      }
      const oldRow = previous?.ocsRows?.find(r => r.code === row.code && r.name === row.name);
      const sameLink = r => r && r.mode === row.mode && (r.productId || '') === (row.productId || '');
      if (!canManage && !row.cancelled && row.mode !== 'unresolved' && !sameLink(oldRow) && !(stored?.names?.includes(row.name) && (sameLink(stored) || row.mode==='linked' && selectionIds(stored).includes(row.productId)))) throw Error('새 재고 연결·차감 제외는 관리자가 확인해야 합니다.');
      if (row.mode === 'linked' && !(supportedProduct(target.products.find(p => p.id === row.productId)) || permissions.ledgerAtomic && stored?.linkPolicy==='ledger-direct' && stored.productId===row.productId && target.products.some(p=>p.id===row.productId&&p.active!==false&&window.OROcsLedger?.needsLedger(p)))) throw Error('연결 제품이 삭제되었거나 별도 장부 대상입니다. 연결을 다시 확인해 주세요.');
      return {code:row.code,name:row.name,section:String(row.section||'').slice(0,250),dose:row.dose,times:row.times,days:row.days,cancelled:!!row.cancelled,qty:row.qty,mode:row.mode,productId:row.mode==='linked'?row.productId:''};
    });
    // 같은 코드의 복수 행은 합산하되 연결 결정은 일치해야 한다.
    for (const row of rows.filter(r=>!multiRow(r) && !r.cancelled && !selectionIds((remote.ocsCatalog||[]).find(c=>c.code===r.code)).length)) if (rows.some(r => !multiRow(r) && !r.cancelled && r.code === row.code && (r.mode !== row.mode || r.productId !== row.productId))) throw Error('같은 코드의 연결 설정이 서로 다릅니다.');
    const productIds = rows.flatMap(rowProductIds);
    if (productIds.length > 20000) throw Error('한 케이스의 수량이 너무 큽니다. 단위를 확인해 주세요.');
    const counts = ids => ids.reduce((m,id) => (m.set(id,(m.get(id)||0)+1),m),new Map());
    const oldCounts = counts(previous?.productIds || []);
    const shortages=[];
    for (const [id,qty] of counts(productIds)) {
      const p = remote.products.find(p => p.id === id) || target.products.find(p => p.id === id);
      const increase=qty-(oldCounts.get(id)||0),stock=Number(p.stock||0);
      if (increase>0 && increase>stock && !stockUnconfirmed(p) && !(p.category==='인체조직'&&p.vendorManaged)) shortages.push({productId:id,name:p.name,orderCode:p.orderCode||'',unit:p.stockUnit||'개',stock,qty,increase,shortage:increase-stock});
    }
    // 허용은 이번 저장에서 확인한 부족 목록에만 적용한다. 동시 변경 시 다시 확인한다.
    if (shortages.length && !(canManage && request.testStockOverride===true && canonical(shortages)===canonical(request.confirmedShortages||[]))) {
      permissions.onStockShortage?.(clone(shortages));
      throw Error('최신 재고 부족: '+shortages.map(p=>`${p.name} [${p.orderCode||p.productId}] 현재 ${p.stock}${p.unit} / 추가 차감 ${p.increase}${p.unit} / 부족 ${p.shortage}${p.unit}`).join('; ')+'. 입력은 유지됩니다.');
    }
    const at = request.at;
    const entry = {
      ...(previous || {}), id:request.id, date:request.date, caseRoom:String(Number(request.caseRoom)), caseOrder:String(Number(request.caseOrder)),
      doctorId:request.doctorId || '', surgeryId:'', surgeryDetail, productIds,
      source:'ocs-paste', ocsRows:rows, ocsOriginalRows:previous?.ocsOriginalRows || rows.map(({code,name,dose,times,days,cancelled})=>({code,name,dose,times,days,cancelled})),
      ocsRevision:(previous?.ocsRevision || 0)+1,
      ...(shortages.length?{ocsStockOverrides:[...(previous?.ocsStockOverrides||[]),{at,by:actor,reason:'test',shortages:clone(shortages)}]}:{}),
      ocsChanges:[...(previous?.ocsChanges || []), ...(previous ? [{at,by:actor,before:previous.ocsRows,after:rows,surgeryBefore:previous.surgeryDetail || '',surgeryAfter:surgeryDetail}] : [])],
      ...(previous ? {} : {createdAt:at,createdBy:actor,createdByName:actor.name || ''}), updatedAt:at,updatedBy:actor,updatedByName:actor.name || ''
    };
    target.usages = [...target.usages.filter(u=>u.id!==entry.id),entry];
    const catalog = clone(remote.ocsCatalog || []);
    for (const row of rows) {
      let item = catalog.find(c=>c.code===row.code);
      if (!item) { item={id:row.code,code:row.code,names:[],firstSeenAt:at,mode:'unresolved',productId:''};catalog.push(item); }
      if (!item.names.includes(row.name)) item.names.push(row.name);
      item.lastSeenAt=at;item.updatedAt=at;
      if (canManage && !multiRow(row) && !row.cancelled && !protectedLink(item)) {item.mode=row.mode;item.productId=row.productId;item.updatedBy=actor;}
    }
    target.ocsCatalog=catalog;
    // 전체 상태가 단일 Firestore 문서이므로 크기 초과 시 부분 저장 없이 중단한다.
    if (!permissions.storageSeparated && new TextEncoder().encode(JSON.stringify(target)).length > 850000) throw Error('저장 공간이 부족합니다. 관리자에게 OCS 목록 저장소 분리를 요청해 주세요.');
  }
  window.OROcs = {parse,prepare,apply,supportedProduct,surgeryName,surgeryCase,isServiceOrder,isPackOrder,surgicalPackProduct,rowProductIds};
  window.createOcsModule = context => {
    const e=context.escapeHtml;
    const productLabel=p=>`${p.orderCode||''} · ${p.name}${p.purchaseSpec?' · '+p.purchaseSpec:''} (${p.stockUnit||'개'})`;
    const linkItem=row=>(context.getState().ocsCatalog||[]).find(c=>c.code===row.code);
    const hasLedgerChoices = row => {
      const item = linkItem(row);
      return item?.linkPolicy === 'ledger-select' && item.names.includes(row.name);
    };
    const mayPick=row=>selectionIds(linkItem(row)).length>0 || context.canManage()&&!protectedLink(linkItem(row));
    const linkLabel=row=>{
      const product=context.getState().products.find(p=>p.id===row.productId&&(supportedProduct(p)||linkItem(row)?.linkPolicy==='ledger-direct'));
      const item=linkItem(row);
      if(row.mode!=='linked' && item?.linkPolicy==='select')return '실제 사용 제품 선택';
      if(item?.linkPolicy==='ledger-select')return '아래에서 실제 제품 선택';
      if(item?.linkPolicy==='ledger-pending')return '제품 확인됨 · 별도 장부 입력';
      if(item?.linkPolicy==='hold')return '확인 보류 · 재고 미반영';
      return row.mode==='linked'?(product?productLabel(product):'기존 연결 확인 필요'):row.mode==='excluded'?'사용량만 기록 · 차감 제외':'미연결 · 재고 미반영';
    };
    const selectionSummary = row => (row && chosenItems(row) || []).map(item => {
      const product = context.getState().products.find(p => p.id === item.productId);
      return (product?.name || '제품 확인 필요') + ' ' + item.qty + '개';
    }).join(', ') || '사용 없음';
    const renderSelections = (row, rowIndex) => {
      const products = context.getState().products;
      const items = chosenItems(row);
      const label = row.mode === 'packs' ? '수술팩' : '제품';
      const permitted = product => row.mode === 'packs'
        ? surgicalPackProduct(product)
        : product.active !== false && window.OROcsLedger.needsLedger(product) && (linkItem(row)?.selectionProductIds || []).includes(product.id);
      return '<div class="ocs-pack-list"><strong>실제 사용 ' + label + '</strong>' +
        items.map((item, itemIndex) => {
          const choices = products.filter(p => permitted(p) || p.id === item.productId);
          const missing = item.productId && !products.some(p => p.id === item.productId);
          return '<div class="ocs-pack-item">' +
            '<select aria-label="' + label + ' 종류 ' + (itemIndex + 1) + '" data-ocs-pack-product="' + rowIndex + ':' + itemIndex + '">' +
            '<option value="">' + label + ' 선택</option>' +
            (missing ? '<option selected value="' + e(item.productId) + '">기존 제품 확인 필요</option>' : '') +
            choices.map(p => '<option value="' + e(p.id) + '"' + (p.id === item.productId ? ' selected' : '') +
              (permitted(p) ? '' : ' disabled') + '>' + e(productLabel(p) + (row.mode === 'selection' && p.company ? ' · ' + p.company : '')) + (permitted(p) ? '' : ' · 선택 불가') + '</option>').join('') +
            '</select><label class="ocs-pack-quantity">개수<input aria-label="' + label + ' 개수 ' + (itemIndex + 1) +
            '" data-ocs-pack-qty="' + rowIndex + ':' + itemIndex + '" type="number" min="1" max="10000" step="1" value="' +
            (item.qty === null ? '' : e(item.qty)) + '"></label>' +
            '<button class="danger" type="button" data-ocs-pack-remove="' + rowIndex + ':' + itemIndex + '" aria-label="' + label + ' ' + (itemIndex + 1) + ' 삭제">삭제</button></div>';
        }).join('') +
        (items.length ? '' : '<p class="helper">' + label + ' 사용 없음 · 재고 반영 0개</p>') +
        '<button class="secondary" type="button" data-ocs-pack-add="' + rowIndex + '"' + (items.length >= 100 ? ' disabled' : '') + '>' + (row.mode === 'packs' ? '팩 추가' : '제품 추가') + '</button></div>';
    };
    let rows=[], previous=null, dirty=false, busy=false, catalogSnapshot=[], excludedCount=0, excludedServiceCount=0;
    const render = (record=null) => {
      previous=record?clone(record):null;rows=record?clone(record.ocsRows):[];dirty=false;
      excludedCount=0;excludedServiceCount=0;
      catalogSnapshot=clone(context.getState().ocsCatalog||[]);
      return `<section class="card" id="ocsPanel"><h2>${record?'OCS 사용 수량 수정':'OCS 처방 붙여넣기'}</h2>
        <p>수술 후 확정된 처방을 복사해 등록하세요. 붙여넣기만으로는 재고가 바뀌지 않습니다.</p>
        <div class="row four"><div><label for="ocsDate">사용일</label><input id="ocsDate" type="date" value="${e(record?.date||context.today())}" ${record?'disabled':''}></div>
        <div><label for="ocsRoom">수술실</label><input id="ocsRoom" type="number" min="1" max="10" value="${e(record?.caseRoom||'')}" ${record?'disabled':''}></div>
        <div><label for="ocsOrder">오늘 순서</label><input id="ocsOrder" type="number" min="1" max="99" value="${e(record?.caseOrder||'')}" ${record?'disabled':''}></div>
        <div><label for="ocsDoctor">원장 코드</label><select id="ocsDoctor"><option value="">선택</option>${context.getState().doctors.filter(d=>d.active!==false||d.id===record?.doctorId).map(d=>`<option value="${e(d.id)}" ${d.id===record?.doctorId?'selected':''}>${e(d.name)}</option>`).join('')}</select></div></div>
        <label for="ocsSurgery">수술명 (붙여넣기 또는 직접 입력)</label><input id="ocsSurgery" type="text" maxlength="200" autocomplete="off" value="${e(record?.surgeryDetail==='OCS 수술 후 사용'?'':record?.surgeryDetail||'')}" placeholder="예: 7-1 Laparoscopic appendectomy">
        <p class="helper">앞에 7-1이 있으면 7번방·첫 번째 수술로 자동 입력합니다. 목록에 없는 수술명도 입력할 수 있습니다. 환자명·등록번호는 입력하지 마세요. 처방 붙여넣기 원문은 저장하지 않습니다.</p>
        <p id="ocsCaseHint" class="helper" role="status"></p>
        ${record?'':`<div class="ocs-paste-box"><button id="ocsExcelOpen" type="button" title="OCS 처방 엑셀 불러오기 (.xlsx)"><svg aria-hidden="true" width="18" height="18" viewBox="0 0 20 20" fill="none"><path d="M6 2h11v16H6zM10 6h5M10 10h5M10 14h5" stroke="currentColor"/><rect x="1" y="5" width="10" height="10" rx="1" fill="currentColor"/><path d="m4 8 4 4m0-4-4 4" stroke="#167345" stroke-width="1.7"/></svg>엑셀 불러오기</button><input id="ocsExcelFile" type="file" accept=".xlsx" hidden><details id="ocsPasteDetails" open><summary><span id="ocsPasteTitle">OCS 처방 붙여넣기</span><span class="ocs-paste-hint">펼치기 / 접기</span></summary><label class="helper" for="ocsPaste">아래 칸을 누르고 Ctrl+V 또는 ⌘V로 붙여넣으세요.</label><textarea id="ocsPaste" rows="3" autocomplete="off" spellcheck="false" wrap="off" placeholder="여기에 OCS 처방을 붙여넣으세요"></textarea></details><div class="ocs-paste-actions"><span id="ocsPasteStatus" role="status">복사한 내용은 읽기 후 지워집니다.</span><button id="ocsParse" type="button">처방 읽기</button></div><div id="ocsExcelSheets" hidden><label for="ocsExcelSheet">읽을 시트 · 한 케이스씩</label><select id="ocsExcelSheet"></select><button id="ocsExcelRead" type="button">선택한 시트 읽기</button></div><p id="ocsExcelStatus" class="helper" role="status"></p></div>`}
        <p id="ocsMessage" role="status"></p><div id="ocsRows"></div>
        <div id="ocsLinkPicker" popover="auto" role="dialog" aria-label="재고 연결 제품 선택"><div class="ocs-picker-heading"><strong id="ocsPickerTitle">재고 연결</strong><button type="button" id="ocsPickerClose" aria-label="제품 검색 닫기">×</button></div><input id="ocsLinkSearch" type="search" aria-label="연결 제품 검색" placeholder="제품명 · 규격 · 물류코드 검색" autocomplete="off"><small id="ocsLinkStatus" role="status" aria-live="polite"></small><div id="ocsLinkOptions"></div></div>
        <div class="ocs-confirm"><input type="checkbox" id="ocsConfirm"><label for="ocsConfirm">수술 후 사용 수량과 연결·미연결 항목을 확인했습니다.</label></div>
        <p id="ocsSaveMessage" role="status" aria-live="polite"></p>
        <div id="ocsUnlinkedNotice" hidden><p id="ocsUnlinkedText"></p><label><input type="checkbox" id="ocsUnlinkedConfirm"> 미연결 항목은 재고 차감 없이 기록만 저장하는 데 동의합니다.</label></div>
        <div id="ocsStockNotice" hidden role="status" aria-live="polite"><strong>재고 부족 품목</strong><div id="ocsStockList"></div>
        ${context.canManage()?'<label><input type="checkbox" id="ocsTestStockConfirm"> 이번 케이스는 테스트이므로 재고 부족을 허용하고 저장합니다.</label><p class="helper">사용량 전체가 저장되며 재고는 0까지 차감됩니다. 부족 수량과 확인자는 이 케이스에 기록됩니다. 다음 케이스에는 자동 적용되지 않습니다.</p>':'<p>관리자에게 재고 확인을 요청해 주세요.</p>'}</div>
        ${record?.ocsStockOverrides?.length?`<details><summary>테스트 재고 부족 허용 이력 (${record.ocsStockOverrides.length}회)</summary>${record.ocsStockOverrides.map(a=>`<p>${e(a.at)} · ${e(a.by?.name||'')}<br>${a.shortages.map(p=>`${e(p.name)} · 부족 ${e(p.shortage)}${e(p.unit)}`).join('<br>')}</p>`).join('')}</details>`:''}
        <button id="ocsSave" type="button">${record?'수량 수정 저장':'확인 후 최종 저장'}</button>
        ${record?'<button id="ocsBack" class="secondary" type="button">사용내역으로</button>':''}
        <details><summary>OCS 코드·명칭 누적 목록 (${(context.getState().ocsCatalog||[]).length}코드)</summary><p class="helper">관리자는 처방 행에서 재고 제품을 선택하면 다음 등록부터 같은 코드·명칭에 적용됩니다. 1회량 1과 선택 제품의 재고 단위 1이 같을 때만 연결하세요. 확인된 인체조직·앵커·랜딩제품은 위에서 제품·개수를 확인하고, 미연결 품목은 직접 입력을 이용하세요.</p>
        <div style="max-height:240px;overflow:auto">${(context.getState().ocsCatalog||[]).map(c=>`<p><strong>${e(c.code)}</strong> · ${c.names.map(e).join(' / ')} · ${c.mode==='linked'?'재고 연결':c.mode==='excluded'?'차감 제외':'연결 필요'}</p>`).join('')}</div></details>
        ${record?`<details><summary>수정 이력 (${record.ocsChanges?.length||0}회)</summary>${(record.ocsChanges||[]).map(c=>`<p>${e(c.at)} · ${e(c.by?.name||'')}<br>${c.after.map((r,i)=>`${e(r.code)}: ${e(c.before[i]?.qty??'?')} → ${e(r.qty)}${multiRow(r)||multiRow(c.before[i]) ? '<br>선택 제품 ' + e(selectionSummary(c.before[i])) + ' → ' + e(selectionSummary(r)) : ''}`).join('<br>')}</p>`).join('')}</details>`:''}
        ${record?(record.ocsChanges||[]).filter(c=>c.surgeryAfter!==undefined&&c.surgeryBefore!==c.surgeryAfter).map(c=>`<p class="helper">수술명 수정 · ${e(c.at)} · ${e(c.by?.name||'')}: ${e(c.surgeryBefore)} → ${e(c.surgeryAfter)}</p>`).join(''):''}
      </section>${context.ledgerHtml?.(record)||''}`;
    };
    function bind() {
      const panel=document.getElementById('ocsPanel');if(!panel)return;
      const $=id=>document.getElementById(id);
      const message=s=>{$('ocsMessage').textContent=s;$('ocsSaveMessage').textContent=s;};
      // 두 입력 방식의 미저장 내용을 서로 덮어쓰지 않는다.
      const protectOtherSave=event=>{if(dirty){event.preventDefault();event.stopImmediatePropagation();message('위 OCS 입력을 먼저 저장하거나 화면을 다시 열어 정리해 주세요.');panel.scrollIntoView({block:'start'});}};
      document.getElementById('useForm')?.addEventListener('submit',protectOtherSave,true);
      document.getElementById('saveUseDraft')?.addEventListener('click',protectOtherSave,true);
      let confirmedShortages=[];
      const showShortages=list=>{confirmedShortages=clone(list);$('ocsStockNotice').hidden=false;if($('ocsTestStockConfirm'))$('ocsTestStockConfirm').checked=false;$('ocsStockList').innerHTML=list.map(p=>`<p><strong>${e(p.name)}</strong> · ${e(p.orderCode||'물류코드 미등록')}<br>현재고 ${e(p.stock)}${e(p.unit)} · 입력 ${e(p.qty)}${e(p.unit)} · 추가 차감 ${e(p.increase)}${e(p.unit)} · <strong>부족 ${e(p.shortage)}${e(p.unit)}</strong></p>`).join('');};
      context.bindLedger?.(previous);
      const touch=()=>{confirmedShortages=[];$('ocsStockNotice').hidden=true;if($('ocsTestStockConfirm'))$('ocsTestStockConfirm').checked=false;dirty=true;$('ocsConfirm').checked=false;$('ocsUnlinkedConfirm').checked=false;$('ocsUnlinkedNotice').hidden=true;};
      const fillSurgeryCase=value=>{
        const parsed=surgeryCase(value);
        if (parsed.caseRoom!==undefined) {
          if(previous && (Number(previous.caseRoom)!==parsed.caseRoom || Number(previous.caseOrder)!==parsed.caseOrder)) throw Error('저장된 케이스와 수술명 앞 번호가 다릅니다. 기존 방·순서는 변경하지 않았습니다.');
          if(!previous){$('ocsRoom').value=parsed.caseRoom;$('ocsOrder').value=parsed.caseOrder;}
          $('ocsCaseHint').textContent=`${parsed.caseRoom}번방 · ${parsed.caseOrder}번째 수술로 인식했습니다.${previous?'':' 위에서 직접 수정할 수 있습니다.'}`;
        }
        $('ocsSurgery').value=parsed.name;
        touch();
      };
      $('ocsSurgery').addEventListener('paste',event=>{
        event.preventDefault();
        try {const input=$('ocsSurgery'),name=surgeryName(event.clipboardData.getData('text/plain'));fillSurgeryCase(input.value.slice(0,input.selectionStart)+name+input.value.slice(input.selectionEnd));}
        catch(error){message(error.message);}
      });
      $('ocsSurgery').addEventListener('change',()=>{try{fillSurgeryCase($('ocsSurgery').value);}catch(error){message(error.message);}});
      ['ocsRoom','ocsOrder'].forEach(id=>$(id).addEventListener('input',()=>{$('ocsCaseHint').textContent='방·순서를 직접 수정했습니다. 저장 전 확인해 주세요.';}));
      const paint=()=>{
        $('ocsRows').innerHTML=rows.length ? '<div class="ocs-sheet"><div class="ocs-sheet-head"><span>처방코드</span><span>품목 · 규격</span><span>사용량</span><span>재고 연결</span></div>'+rows.map((r,i)=>
          (i===0 || r.section!==rows[i-1].section ? '<div class="ocs-sheet-section">'+e(r.section||'처방 목록')+'</div>' : '')+
          (multiRow(r) ? `<div class="item ocs-sheet-row ocs-pack-row"><span class="ocs-sheet-code">${e(r.code)}</span><div class="ocs-sheet-name">${e(r.name)}<small>처방 원본 ${e(r.dose)} × ${e(r.times)}회 × ${e(r.days)}일 · ${r.mode==='packs'?'팩':'제품'} 개수는 별도 입력</small></div>${renderSelections(r,i)}</div>` :
          `<div class="item ocs-sheet-row"><span class="ocs-sheet-code">${e(r.code)}</span><div class="ocs-sheet-name">${e(r.name)}<small>원본 ${e(r.dose)} × ${e(r.times)}회 × ${e(r.days)}일${r.times!==1||r.days!==1?' · 실제 사용량 확인':''}</small></div>
          <input id="ocsQty${i}" aria-label="${e(r.name)} 사용 수량" data-ocs-qty="${i}" type="number" min="0" max="10000" step="1" value="${r.qty===null?'':r.qty}">
          <button type="button" class="ocs-link-control" id="ocsLink${i}" data-ocs-open="${i}" aria-label="${e(r.name)} 재고 연결" aria-haspopup="dialog" title="${e(linkLabel(r))}" ${mayPick(r)?'':'disabled'}><span>${e(linkLabel(r))}</span><span aria-hidden="true">▾</span></button>${isPackOrder(r)?'<button class="secondary ocs-pack-convert" type="button" data-ocs-enable-packs="'+i+'">수술팩 직접 선택</button>':hasLedgerChoices(r)?'<button class="secondary ocs-pack-convert" type="button" data-ocs-enable-selection="'+i+'">실제 제품 선택</button>':''}</div>`)).join('')+'</div>' : '';
        message(`${excludedServiceCount?`비용·검사 ${excludedServiceCount}행 제외 · `:''}${excludedCount?`삭제 ${excludedCount}행 제외 · `:''}${rows.length?`등록 대상 ${rows.length}행 · 미연결 ${rows.filter(r=>r.mode==='unresolved').length}행은 재고에 반영되지 않습니다.`:'등록할 처방이 없습니다.'}`);
        $('ocsSave').disabled=!rows.length;
      };
      let pickerRow=null;
      const picker=$('ocsLinkPicker');
      const filterLinks=()=>{
        if(pickerRow===null)return;
        const normalize=value=>String(value||'').normalize('NFKC').toLocaleLowerCase().replace(/\s+/g,' ').trim();
        const terms=normalize($('ocsLinkSearch').value).split(' ').filter(Boolean);
        const found=context.getState().products.filter(supportedProduct).filter(p=>!selectionIds(linkItem(rows[pickerRow])).length || selectionIds(linkItem(rows[pickerRow])).includes(p.id)).filter(p=>terms.every(term=>normalize([p.name,p.purchaseName,p.purchaseSpec,p.orderCode].join(' ')).includes(term)));
        const row=rows[pickerRow],selected=row.mode==='linked'?'p:'+row.productId:row.mode;
        const options=[...(selectionIds(linkItem(row)).length?[]:[{value:'unresolved',label:'미연결 · 재고 미반영'},{value:'excluded',label:'사용량만 기록 · 차감 제외'}]),...found.map(p=>({value:'p:'+p.id,label:productLabel(p)}))];
        $('ocsLinkStatus').textContent=found.length?`${found.length}개 제품 · 선택해야 연결이 바뀝니다.`:'일치하는 제품이 없습니다. 기존 연결은 유지됩니다.';
        $('ocsLinkOptions').innerHTML=options.map(o=>`<button type="button" data-ocs-choice="${e(o.value)}" aria-pressed="${selected===o.value}">${e(o.label)}</button>`).join('');
      };
      const closePicker=()=>{picker.hidePopover();$('ocsLink'+pickerRow)?.focus();};
      $('ocsPickerClose').addEventListener('click',closePicker);
      panel.addEventListener('click',event=>{
        const packAction = event.target.closest('[data-ocs-pack-add], [data-ocs-pack-remove], [data-ocs-enable-packs], [data-ocs-enable-selection]');
        if (packAction) {
          if (busy) return;
          if (packAction.hasAttribute('data-ocs-enable-selection')) {
            const row = rows[Number(packAction.dataset.ocsEnableSelection)];
            if (!hasLedgerChoices(row)) return;
            row.selectedItems = [{productId:'', qty:1}];
            row.mode = 'selection';
            row.productId = '';
          } else if (packAction.hasAttribute('data-ocs-enable-packs')) {
            const row = rows[Number(packAction.dataset.ocsEnablePacks)];
            const linked = row.mode === 'linked' && surgicalPackProduct(context.getState().products.find(p => p.id === row.productId));
            row.packItems = [{productId:linked ? row.productId : '', qty:linked && row.qty > 0 ? row.qty : 1}];
            row.mode = 'packs';
            row.productId = '';
          } else if (packAction.hasAttribute('data-ocs-pack-add')) {
            const row = rows[Number(packAction.dataset.ocsPackAdd)];
            if (chosenItems(row).length >= 100) return;
            chosenItems(row).push({productId:'', qty:1});
          } else {
            const [rowIndex, itemIndex] = packAction.dataset.ocsPackRemove.split(':').map(Number);
            chosenItems(rows[rowIndex]).splice(itemIndex,1);
          }
          touch();
          paint();
          return;
        }
        const opener=event.target.closest('[data-ocs-open]');
        if(opener && mayPick(rows[Number(opener.dataset.ocsOpen)])){
          pickerRow=Number(opener.dataset.ocsOpen);$('ocsLinkSearch').value='';$('ocsPickerTitle').textContent=rows[pickerRow].name;filterLinks();
          const rect=opener.getBoundingClientRect(),width=Math.min(440,innerWidth-24),height=Math.min(360,innerHeight-24);
          picker.style.width=width+'px';picker.style.maxHeight=height+'px';
          picker.style.left=Math.max(12,Math.min(rect.right-width,innerWidth-width-12))+'px';
          picker.style.top=Math.max(12,Math.min(rect.bottom+4,innerHeight-height-12))+'px';
          picker.showPopover();$('ocsLinkSearch').focus();return;
        }
        const choice=event.target.closest('[data-ocs-choice]');
        if(!choice || pickerRow===null || !mayPick(rows[pickerRow]))return;
        const row=rows[pickerRow],v=choice.dataset.ocsChoice;
        row.mode=v.startsWith('p:')?'linked':v;row.productId=v.startsWith('p:')?v.slice(2):'';touch();
        const button=$('ocsLink'+pickerRow);button.querySelector('span').textContent=linkLabel(row);button.title=linkLabel(row);closePicker();
        message(`${excludedServiceCount?`비용·검사 ${excludedServiceCount}행 제외 · `:''}${excludedCount?`삭제 ${excludedCount}행 제외 · `:''}등록 대상 ${rows.length}행 · 미연결 ${rows.filter(r=>r.mode==='unresolved').length}행은 재고에 반영되지 않습니다.`);
      });
      picker.addEventListener('keydown',event=>{
        if(event.key==='Escape'){event.preventDefault();closePicker();return;}
        if(!['ArrowDown','ArrowUp'].includes(event.key))return;
        const options=[...$('ocsLinkOptions').querySelectorAll('button')];
        const i=options.indexOf(document.activeElement),next=event.key==='ArrowDown'?Math.min(i+1,options.length-1):Math.max(i-1,0);
        event.preventDefault();options[next]?.focus();
      });
      // 스크롤할 때 목록만 닫으며 행의 연결과 수량은 보존한다.
      panel.addEventListener('wheel',event=>{if(picker.matches(':popover-open')&&!picker.contains(event.target))picker.hidePopover();},{passive:true});
      $('ocsExcelOpen')?.addEventListener('click',()=>{if(!busy)$('ocsExcelFile').click();});
      paint();
      panel.addEventListener('input',event=>{
        if(event.target.id==='ocsLinkSearch'){filterLinks();return;}
        if(['ocsConfirm','ocsUnlinkedConfirm','ocsTestStockConfirm'].includes(event.target.id))return;
        if(event.target.id==='ocsPaste'){
          const hasText=!!event.target.value.trim();
          if(hasText)message('');
          $('ocsPasteTitle').textContent=hasText?'복사한 내용이 준비되었습니다':'OCS 처방 붙여넣기';
          $('ocsPasteStatus').textContent=hasText?'처방 읽기를 누르면 품목과 수량이 정리됩니다.':'복사한 내용은 읽기 후 지워집니다.';
          if(hasText && (event.inputType==='insertFromPaste' || (event.data||'').length>20)){$('ocsPasteDetails').open=false;$('ocsParse').focus();}
        }
        touch();
        if (event.target.hasAttribute('data-ocs-pack-product')) {
          const [rowIndex,itemIndex] = event.target.dataset.ocsPackProduct.split(':').map(Number);
          chosenItems(rows[rowIndex])[itemIndex].productId = event.target.value;
        }
        if (event.target.hasAttribute('data-ocs-pack-qty')) {
          const [rowIndex,itemIndex] = event.target.dataset.ocsPackQty.split(':').map(Number);
          chosenItems(rows[rowIndex])[itemIndex].qty = number(event.target.value);
        }
        if(event.target.hasAttribute('data-ocs-qty'))rows[Number(event.target.dataset.ocsQty)].qty=number(event.target.value);
      });
      $('ocsParse')?.addEventListener('click',()=>{
        try {catalogSnapshot=clone(context.getState().ocsCatalog||[]);const parsed=parse($('ocsPaste').value);excludedCount=parsed.excludedCount;excludedServiceCount=parsed.excludedServiceCount||0;rows=prepare(parsed,catalogSnapshot);$('ocsPaste').value='';$('ocsPasteTitle').textContent='다른 처방 다시 붙여넣기';$('ocsPasteStatus').textContent=`읽기 완료 · 등록 대상 ${rows.length}행${excludedCount?` · 삭제 ${excludedCount}행 제외`:''}${excludedServiceCount?` · 비용·검사 ${excludedServiceCount}행 제외`:''}`;touch();paint();}
        catch(error){rows=[];excludedCount=0;excludedServiceCount=0;touch();paint();message(error.message);$('ocsPasteTitle').textContent='복사한 내용 확인하기';$('ocsPasteStatus').textContent='읽지 못했습니다. 내용을 펼쳐 확인하거나 다시 붙여넣으세요.';}
      });
      let excelBook=null;
      const acceptExcel=()=>{
        const parsed=window.OROcsExcel.parseSheet(excelBook,$('ocsExcelSheet').value);
        catalogSnapshot=clone(context.getState().ocsCatalog||[]);excludedCount=parsed.excludedCount;excludedServiceCount=parsed.excludedServiceCount||0;
        rows=prepare(parsed,catalogSnapshot);touch();paint();$('ocsPaste').value='';
        $('ocsExcelStatus').textContent=`엑셀 읽기 완료 · ${rows.length}행 · 삭제 ${excludedCount}행 / 비용·검사 ${excludedServiceCount}행 제외. 아직 저장되지 않았습니다.`;
      };
      $('ocsExcelFile')?.addEventListener('change',async()=>{
        const file=$('ocsExcelFile').files[0];if(!file)return;
        if(busy){message('저장이 끝난 뒤 파일을 선택해 주세요.');return;}
        busy=true;$('ocsSave').disabled=true;excelBook=null;$('ocsExcelSheets').hidden=true;$('ocsExcelStatus').textContent='엑셀 읽는 중…';
        try {
          excelBook=await window.OROcsExcel.read(file);
          $('ocsExcelSheet').innerHTML=excelBook.SheetNames.map(name=>`<option value="${e(name)}">${e(name)}</option>`).join('');
          if(excelBook.SheetNames.length===1)acceptExcel();
          else {$('ocsExcelSheets').hidden=false;$('ocsExcelStatus').textContent='읽을 시트를 선택해 주세요. 여러 시트를 합치지 않습니다.';}
        } catch(error){message(error.message);$('ocsExcelStatus').textContent='엑셀을 읽지 못했습니다. 기존 입력 내용은 유지됩니다.';}
        finally {busy=false;$('ocsSave').disabled=!rows.length;$('ocsExcelFile').value='';}
      });
      $('ocsExcelRead')?.addEventListener('click',()=>{if(busy)return;try{acceptExcel();}catch(error){message(error.message);}});
      $('ocsBack')?.addEventListener('click',()=>{if(!dirty||confirm('저장하지 않은 변경을 닫을까요?')){dirty=false;context.back();}});
      $('ocsSave').addEventListener('click',async()=>{
        if(busy)return;
        if(context.otherFormDirty?.()){message('아래 기존 사용입력에 저장하지 않은 내용이 있습니다. 먼저 저장하거나 새 케이스 입력으로 정리해 주세요.');return;}
        try {if(surgeryCase($('ocsSurgery').value).caseRoom!==undefined){fillSurgeryCase($('ocsSurgery').value);message('자동 입력된 방·순서를 확인한 뒤 확인에 체크해 주세요.');return;}}catch(error){message(error.message);return;}
        const date=$('ocsDate').value,caseRoom=$('ocsRoom').value,caseOrder=$('ocsOrder').value;
        const invalid=context.validateCase(caseRoom,caseOrder);
        if(invalid||!date||!$('ocsDoctor').value){message(invalid||'사용일과 원장 코드를 선택해 주세요.');return;}
        let surgeryDetail;
        try {surgeryDetail=surgeryName($('ocsSurgery').value);}catch(error){message(error.message);return;}
        if(!rows.length||!$('ocsConfirm').checked){message('처방을 읽고 사용 수량 확인에 체크해 주세요.');return;}
        const unresolved=rows.filter(r=>r.mode==='unresolved').length;
        if(unresolved&&!$('ocsUnlinkedConfirm').checked){
          $('ocsUnlinkedText').textContent=`미연결 ${unresolved}행은 기록만 저장되며 재고가 차감되지 않습니다.`;
          $('ocsUnlinkedNotice').hidden=false;message('아래 미연결 항목 저장 동의에 체크한 뒤 최종 저장을 눌러 주세요.');return;
        }
        const request={testStockOverride:!!$('ocsTestStockConfirm')?.checked,confirmedShortages:clone(confirmedShortages),id:previous?.id||context.uid(),previous:clone(previous),catalogSnapshot:clone(catalogSnapshot),rows:clone(rows),date,caseRoom,caseOrder,doctorId:$('ocsDoctor').value,surgeryDetail,at:new Date().toISOString()};
        const packControls = [...panel.querySelectorAll('[data-ocs-pack-product], [data-ocs-pack-qty], [data-ocs-pack-add], [data-ocs-pack-remove], [data-ocs-enable-packs], [data-ocs-enable-selection]')];
        const disabledBeforeSave = packControls.map(control => control.disabled);
        packControls.forEach(control => { control.disabled = true; });
        busy=true;$('ocsSave').disabled=true;$('ocsSave').textContent='저장 중…';message('서버에 저장 중입니다. 잠시 기다려 주세요.');
        let failedShortages=null;
        try {
          const saved=await context.saveState('OCS 사용 기록 저장 완료',{requireTransaction:true,prepareWrites:context.ledgerWrites?.(request),preserveFormOnFailure:true,apply:(target,remote)=>apply(target,remote,request,{
            canEdit:context.canEdit(),canManage:context.canManage(),canModify:context.canModify,actor:context.actor()||{},stockUnconfirmed:context.stockUnconfirmed,storageSeparated:!!context.storageSeparated?.(),ledgerAtomic:!!context.ledgerWrites,onStockShortage:list=>{failedShortages=list;}
          })});
          if(saved){dirty=false;context.saved(request.id);}else if(failedShortages){showShortages(failedShortages);message('재고가 부족합니다. 아래 품목·수량을 확인해 주세요.');$('ocsStockNotice').scrollIntoView({block:'nearest'});}else message('저장하지 못했습니다. 입력은 유지됩니다. 오류 안내를 확인해 주세요.');
        } catch(error) {if(failedShortages)showShortages(failedShortages);message(`저장하지 못했습니다: ${error.message || '알 수 없는 오류'}. 입력은 유지됩니다.`);
        } finally {packControls.forEach((control,index) => { control.disabled = disabledBeforeSave[index]; });busy=false;if($('ocsSave')){$('ocsSave').disabled=false;$('ocsSave').textContent=previous?'수량 수정 저장':'확인 후 최종 저장';}}
      });
    }
    return {render,bind,isDirty:()=>dirty};
  };
})();
