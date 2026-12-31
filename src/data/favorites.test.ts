import test from 'node:test'; import assert from 'node:assert/strict';
import {canonicalBuiltinId,dedupeServices,scannedServiceId} from './favorites';
test('scan identity dedupes duplicates',()=>{const a={id:'x1',name:'Game',executables:['Game.exe']};const b={id:'x2',name:'game',executables:['game.EXE']};assert.equal(dedupeServices([a,b]).length,1);assert.equal(scannedServiceId(a),scannedServiceId(b));});
test('steam identity wins',()=>{assert.equal(scannedServiceId({name:'A',executables:['a.exe'],steamAppId:42}),'scanned-steam-42')});
test('duplicate exe canonicalizes to any built-in, not only Discord',()=>{
 const builtins=[{id:'steam',name:'Steam',category:'launchers',logoKey:'',brandColor:'',executables:['steam.exe'],domains:[]},{id:'discord',name:'Discord',category:'discord',logoKey:'',brandColor:'',executables:['Discord.exe'],domains:[]}] as any;
 assert.equal(canonicalBuiltinId({id:'scan1',executables:['STEAM.EXE']},builtins),'steam');
 assert.equal(canonicalBuiltinId({id:'scan2',executables:['Discord.exe']},builtins),'discord');
 assert.equal(canonicalBuiltinId({id:'scan3',executables:['Other.exe']},builtins),null);
});
