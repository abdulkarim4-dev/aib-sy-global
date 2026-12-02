const DB_NAME='aib-inventory-upload-v1',STORE='jobs',SYNC_TAG='aib-inventory-image-upload';
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
function openQueueDb(){return new Promise((resolve,reject)=>{const req=indexedDB.open(DB_NAME,1);req.onupgradeneeded=()=>{if(!req.result.objectStoreNames.contains(STORE))req.result.createObjectStore(STORE,{keyPath:'id'})};req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error)})}
async function getJobs(){const db=await openQueueDb();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readonly'),req=tx.objectStore(STORE).getAll();req.onsuccess=()=>resolve((req.result||[]).sort((a,b)=>a.createdAt-b.createdAt));req.onerror=()=>reject(req.error)})}finally{db.close()}}
async function deleteJob(id){const db=await openQueueDb();try{await new Promise((resolve,reject)=>{const tx=db.transaction(STORE,'readwrite');tx.objectStore(STORE).delete(id);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error)})}finally{db.close()}}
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
 let jobs=await getJobs();if(!jobs.length)return;
 let failed=0;
 await notify('مجموعة AIB','بدأ رفع '+jobs.length+' صورة إلى المخزون.','aib-upload-progress');
 while(jobs.length){
  const job=jobs[0];
  try{
   const response=await fetch('/inventory/products/'+encodeURIComponent(job.productId)+'/images/add',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+job.token},body:JSON.stringify({images:[job.image]})});
   if(!response.ok){
    let detail='HTTP '+response.status;try{const data=await response.json();detail=data.detail||detail}catch(e){}
    if(response.status>=500||response.status===429)throw new Error(detail);
    failed++;
    await deleteJob(job.id);
    await notify('تعذر رفع صورة إلى AIB',detail+' — افتح التطبيق وسجّل الدخول ثم أعد المحاولة.','aib-upload-error');
   }else{
    await deleteJob(job.id);
    const remaining=(await getJobs()).length;
    await notify('AIB — جاري رفع الصور','تم رفع الصورة '+job.index+' من '+job.total+'. المتبقي الآن: '+remaining+'.','aib-upload-progress');
   }
  }catch(error){
   await notify('توقف رفع صور AIB مؤقتاً','سيعيد Android المحاولة عند توفر الشبكة والسماح بالنشاط في الخلفية.','aib-upload-paused');
   throw error;
  }
  jobs=await getJobs();
 }
 if(failed)await notify('انتهى رفع صور AIB مع أخطاء','نجح رفع الصور المتاحة، وتعذر رفع '+failed+' صورة. افتح التطبيق وأعد محاولة الصور المتعذرة.','aib-upload-error');
 else await notify('اكتمل رفع صور AIB','تم رفع جميع الصور المحفوظة في طابور المخزون بنجاح.','aib-upload-complete');
}
self.addEventListener('notificationclick',event=>{event.notification.close();event.waitUntil((async()=>{const all=await self.clients.matchAll({type:'window',includeUncontrolled:true});for(const client of all){if('focus' in client){await client.focus();return client.navigate('/accounting')}}return self.clients.openWindow('/accounting')})())});
