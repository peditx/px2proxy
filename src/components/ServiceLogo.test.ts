import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hasFixedIcon } from './ServiceLogo';

test('muse, antigravity and suno use fixed bundled icons', () => {
  assert.equal(hasFixedIcon('muse'), true);
  assert.equal(hasFixedIcon('antigravity'), true);
  assert.equal(hasFixedIcon('suno'), true);
  for (const daw of ['flstudio','ableton','cubase','studioone','protools','reaper','bitwig','reason','cakewalk','audacity','ilok','wavescentral','nativeaccess','uaconnect','arturia','splice','googleflowmusic']) {
    assert.equal(hasFixedIcon(daw), true, daw);
  }
  for (const video of ['capcut','premierepro','aftereffects','photoshop','illustrator','creativecloud','davinciresolve','vegaspro','sonycatalyst','filmora','camtasia','obsstudio']) {
    assert.equal(hasFixedIcon(video), true, video);
  }
  assert.equal(hasFixedIcon('discord'), false);
});
