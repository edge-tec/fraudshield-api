<x-app-layout>
    <x-slot name="header">
        <h2 class="font-semibold text-xl text-gray-800 leading-tight">
            {{ __('IP Reputation Checker') }}
        </h2>
    </x-slot>

    <div class="py-12" x-data="ipChecker()">
        <div class="max-w-7xl mx-auto sm:px-6 lg:px-8">
            <!-- Search Card -->
            <div class="bg-white overflow-hidden shadow-sm sm:rounded-lg mb-6">
                <div class="p-6 text-gray-900">
                    <h3 class="text-lg font-medium text-gray-900 mb-4">Investigate an IP Address</h3>
                    <form @submit.prevent="checkIp" class="flex gap-4">
                        <input x-model="ip" type="text" placeholder="e.g. 8.8.8.8" class="border-gray-300 focus:border-indigo-500 focus:ring-indigo-500 rounded-md shadow-sm block w-full max-w-md" required>
                        <button type="submit" class="inline-flex items-center px-4 py-2 bg-indigo-600 border border-transparent rounded-md font-semibold text-xs text-white uppercase tracking-widest hover:bg-indigo-700 focus:bg-indigo-700 active:bg-indigo-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2 transition ease-in-out duration-150" :disabled="loading">
                            <span x-show="!loading">Analyze IP</span>
                            <span x-show="loading">Scanning...</span>
                        </button>
                    </form>
                    <p x-show="error" class="mt-2 text-sm text-red-600" x-text="error"></p>
                </div>
            </div>

            <!-- Results Card -->
            <template x-if="result">
                <div class="bg-white overflow-hidden shadow-sm sm:rounded-lg">
                    <div class="p-6 text-gray-900 border-b border-gray-200">
                        <div class="flex items-center justify-between mb-6">
                            <h3 class="text-2xl font-bold">Analysis for: <span x-text="result.ip" class="text-indigo-600"></span></h3>
                            <div class="px-4 py-2 rounded-full font-bold text-white text-sm tracking-wider"
                                 :class="{
                                     'bg-green-500': result.risk_level === 'CLEAN',
                                     'bg-yellow-500': result.risk_level === 'LOW_RISK',
                                     'bg-orange-500': result.risk_level === 'SUSPICIOUS',
                                     'bg-red-600': result.risk_level === 'HIGH_RISK' || result.risk_level === 'CRITICAL_FRAUD'
                                 }"
                                 x-text="result.risk_level">
                            </div>
                        </div>

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                            <!-- Geo Info -->
                            <div class="bg-gray-50 p-4 rounded-lg border border-gray-200 relative">
                                <h4 class="font-semibold text-gray-700 mb-3 border-b pb-2">Geolocation (Enforced)</h4>
                                <template x-if="result.geo.locked">
                                    <div class="absolute top-4 right-4 bg-green-100 text-green-800 text-xs px-2 py-1 rounded-md font-bold flex items-center">
                                        <svg class="w-3 h-3 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"></path></svg>
                                        LOCKED
                                    </div>
                                </template>
                                <div class="grid grid-cols-2 gap-y-2 text-sm">
                                    <div class="text-gray-500">Country</div>
                                    <div class="font-medium" x-text="result.geo.country"></div>
                                    <div class="text-gray-500">Region</div>
                                    <div class="font-medium" x-text="result.geo.region"></div>
                                    <div class="text-gray-500">City</div>
                                    <div class="font-medium" x-text="result.geo.city"></div>
                                    <div class="text-gray-500 mt-2">Source of Truth</div>
                                    <div class="mt-2"><span class="bg-indigo-100 text-indigo-800 text-xs px-2 py-1 rounded" x-text="result.geo.source_of_truth"></span></div>
                                </div>
                            </div>

                            <!-- Network Info -->
                            <div class="bg-gray-50 p-4 rounded-lg border border-gray-200">
                                <h4 class="font-semibold text-gray-700 mb-3 border-b pb-2">Network Profile</h4>
                                <div class="grid grid-cols-2 gap-y-2 text-sm">
                                    <div class="text-gray-500">ASN</div>
                                    <div class="font-medium" x-text="result.geo.asn"></div>
                                    <div class="text-gray-500">ISP / Organization</div>
                                    <div class="font-medium" x-text="result.geo.isp"></div>
                                    <div class="text-gray-500 mt-2">Fraud Score</div>
                                    <div class="mt-2 font-bold text-lg" :class="result.fraud_score > 60 ? 'text-red-600' : 'text-gray-900'" x-text="result.fraud_score + '/100'"></div>
                                </div>
                            </div>
                        </div>

                        <!-- Signals -->
                        <div class="mt-6">
                            <h4 class="font-semibold text-gray-700 mb-3">Threat Detections</h4>
                            <div class="grid grid-cols-2 sm:grid-cols-4 gap-4">
                                <template x-for="(prob, type) in result.detections" :key="type">
                                    <div class="border rounded-md p-3 text-center" :class="prob > 0.5 ? 'bg-red-50 border-red-200' : 'bg-gray-50 border-gray-200'">
                                        <div class="text-xs text-gray-500 uppercase tracking-wide mb-1" x-text="type"></div>
                                        <div class="text-lg font-bold" :class="prob > 0.5 ? 'text-red-600' : 'text-gray-700'" x-text="Math.round(prob * 100) + '%'"></div>
                                    </div>
                                </template>
                            </div>
                        </div>
                    </div>
                </div>
            </template>
        </div>
    </div>

    <script>
        document.addEventListener('alpine:init', () => {
            Alpine.data('ipChecker', () => ({
                ip: '',
                loading: false,
                result: null,
                error: null,
                
                async checkIp() {
                    if (!this.ip) return;
                    this.loading = true;
                    this.error = null;
                    this.result = null;
                    
                    try {
                        const response = await fetch(`/api/investigate/${this.ip}`);
                        if (!response.ok) throw new Error('API request failed');
                        this.result = await response.json();
                    } catch (e) {
                        this.error = "Failed to analyze IP address. Please ensure it is valid.";
                    } finally {
                        this.loading = false;
                    }
                }
            }))
        })
    </script>
</x-app-layout>
