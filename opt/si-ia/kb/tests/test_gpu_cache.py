import importlib.util
import unittest

spec = importlib.util.spec_from_file_location('gpu_cache', '/usr/local/lib/si-ia/ops/si_gpu_cache.py')
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)
EMPTY = {'queue_running': [], 'queue_pending': []}
GPU = {'devices': [{'torch_vram_total': 12 * 1024**3, 'torch_vram_free': 0}]}
MODELS = [{'size_vram': 12 * 1024**3}]


class CachePolicy(unittest.TestCase):
    def test_idle_grace_and_cooldown(self):
        state, action = cache.decision({}, EMPTY, GPU, MODELS, 1000, 'boot')
        self.assertFalse(action)
        state, action = cache.decision(state, EMPTY, GPU, MODELS, 1059, 'boot')
        self.assertFalse(action)
        state, action = cache.decision(state, EMPTY, GPU, MODELS, 1060, 'boot')
        self.assertTrue(action)
        state['derniere_demande'] = 1060
        self.assertFalse(cache.decision(state, EMPTY, GPU, MODELS, 1100, 'boot')[1])

    def test_active_or_pending_image_is_preserved(self):
        previous = {'boot': 'boot', 'inactif_depuis': 1}
        for key in EMPTY:
            queue = {**EMPTY, key: ['image']}
            state, action = cache.decision(previous, queue, GPU, MODELS, 1000, 'boot')
            self.assertFalse(action)
            self.assertNotIn('inactif_depuis', state)

    def test_no_llm_or_no_comfy_weights_or_new_boot(self):
        previous = {'boot': 'boot', 'inactif_depuis': 1}
        self.assertFalse(cache.decision(previous, EMPTY, GPU, [], 1000, 'boot')[1])
        self.assertFalse(cache.decision(previous, EMPTY, {'devices': []}, MODELS, 1000, 'boot')[1])
        self.assertFalse(cache.decision(previous, EMPTY, GPU, MODELS, 1000, 'new-boot')[1])


if __name__ == '__main__':
    unittest.main()
