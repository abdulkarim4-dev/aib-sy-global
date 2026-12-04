const DB_NAME='aib-inventory-upload-v1',STORE='jobs',SYNC_TAG='aib-inventory-image-upload';
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
function openQueueDb(){return new Promise((resolve,reject)=>{const req=indexedDB.open(DB_NAME,1);req.onupgradeneeded=()=>{if(!req.result.objectStoreNames.contains(STORE))req.result.createObjectStore(STORE,{keyPath:'id'})};req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error)})}
async function getNextBatch(limit=3){
 const db=await openQueueDb();
 try{return await new Promise((resolve,reject)=>{
  const tx=db.transaction(STORE,'readonly'),req=tx.objectStore(STORE).openCursor();
  const batch=[];let productId=null;
  req.onsuccess=()=>{
   const cursor=req.result;
   if(!cursor||batch.length>=limit){resolve(batch);return}
   const job=cursor.value;
   if(productId===null)productId=job.productId;
   if(job.productId===productId)batch.push(job);
   cursor.continue();
  };
  req.onerror=()=>reject(req.error);
 })}finally{db.close()}
}
async function deleteJobs(ids){const db=await openQueueDb();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE);ids.forEach(id=>store.delete(id));tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
async function countJobs(){const db=await openQueueDb();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readonly'),req=tx.objectStore(STORE).count();req.onsuccess=()=>resolve(req.result||0);req.onerror=()=>reject(req.error)})}finally{db.close()}}
async function clearJobs(){const db=await openQueueDb();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite');tx.objectStore(STORE).clear();tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
async function notify(title,body,tag='aib-upload-progress'){try{await self.registration.showNotification(title,{body,tag,icon:'/aib-logo.png',badge:'/aib-logo.png',renotify:true,silent:false,vibrate:[160,90,160],timestamp:Date.now(),data:{url:'/accounting'}})}catch(e){}}
let activeQueueRun=null;
function runQueueOnce(){if(activeQueueRun)return activeQueueRun;activeQueueRun=processQueue().finally(()=>{activeQueueRun=null});return activeQueueRun}
self.addEventListener('message',event=>{
 if(event.data?.type==='AIB_CLEAR_UPLOAD_QUEUE')event.waitUntil(clearJobs());
 if(event.data?.type==='AIB_START_UPLOAD_QUEUE')event.waitUntil(runQueueOnce());
});
self.addEventListener('sync',event=>{if(event.tag===SYNC_TAG)event.waitUntil(runQueueOnce())});
async function processQueue(){
 let failed=0,uploaded=0;
 const initial=await countJobs();if(!initial)return;
 await notify('مجموعة AIB','بدأ رفع '+initial+' صورة إلى المخزون.','aib-upload-progress');
 while(true){
  const batch=await getNextBatch(3);if(!batch.length)break;
  const first=batch[0],ids=batch.map(job=>job.id);
  try{
   const response=await fetch('/inventory/products/'+encodeURIComponent(first.productId)+'/images/add',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+first.token},body:JSON.stringify({images:batch.map(job=>job.image)})});
   if(!response.ok){
    let detail='HTTP '+response.status;try{const data=await response.json();detail=data.detail||detail}catch(e){}
    if(response.status>=500||response.status===429||response.status===401||response.status===403)throw new Error(detail);
    failed+=batch.length;
    await deleteJobs(ids);
    await notify('تعذر رفع صور إلى AIB',detail+' — افتح التطبيق وتحقق من صلاحية الدخول.','aib-upload-error');
   }else{
    await deleteJobs(ids);
    uploaded+=batch.length;
    const remaining=await countJobs();
    await notify('AIB — جاري رفع الصور','تم رفع '+uploaded+' من '+initial+' صورة. المتبقي الآن: '+remaining+'.','aib-upload-progress');
   }
  }catch(error){
   await notify('توقف رفع صور AIB مؤقتاً','تم الاحتفاظ بالصور غير المرفوعة. سيعيد Android المحاولة عند توفر الشبكة أو بعد تجديد تسجيل الدخول.','aib-upload-paused');
   throw error;
  }
 }
 if(failed)await notify('انتهى رفع صور AIB مع أخطاء','نجح رفع '+uploaded+' صورة، وتعذر رفع '+failed+' صورة. الصور المتعذرة بقيت محفوظة في الطابور عند أخطاء الاتصال أو تسجيل الدخول.','aib-upload-error');
 else await notify('اكتمل رفع صور AIB','تم رفع جميع الصور المحفوظة في طابور المخزون بنجاح.','aib-upload-complete');
}
self.addEventListener('notificationclick',event=>{event.notification.close();event.waitUntil((async()=>{const all=await self.clients.matchAll({type:'window',includeUncontrolled:true});for(const client of all){if('focus' in client){await client.focus();return client.navigate('/accounting')}}return self.clients.openWindow('/accounting')})())});
