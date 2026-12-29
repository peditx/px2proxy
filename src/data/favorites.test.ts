import test from 'node:test'; import assert from 'node:assert/strict';
import {dedupeServices,scannedServiceId} from './favorites';
test('scan identity dedupes duplicates',()=>{const a={id:'x1',name:'Game',executables:['Game.exe']};const b={id:'x2',name:'game',executables:['game.EXE']};assert.equal(dedupeServices([a,b]).length,1);assert.equal(scannedServiceId(a),scannedServiceId(b));});
test('steam identity wins',()=>{assert.equal(scannedServiceId({name:'A',executables:['a.exe'],steamAppId:42}),'scanned-steam-42')});
