#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_MPE* (Multi-Processing Element) parsing functions through pipelines
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0; // Need minimum size for basic parsing
    }

    // Test 1: Try to parse as ICC profile first (this might fail, that's OK)
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // If we successfully opened a profile, test MPE pipeline tags
        cmsPipeline* pipelineA2B = (cmsPipeline*)cmsReadTag(hProfile, cmsSigAToB0Tag);
        if (pipelineA2B) {
            cmsUInt32Number inputChannels = cmsPipelineInputChannels(pipelineA2B);
            cmsUInt32Number outputChannels = cmsPipelineOutputChannels(pipelineA2B);
            
            if (inputChannels > 0 && inputChannels <= 16 && 
                outputChannels > 0 && outputChannels <= 16) {
                
                cmsFloat32Number input[16] = {0};
                cmsFloat32Number output[16] = {0};
                
                // Simple test values
                for (cmsUInt32Number i = 0; i < inputChannels && i < 4; i++) {
                    input[i] = 0.5f;
                }
                
                cmsPipelineEvalFloat(input, output, pipelineA2B);
            }
        }
        
        // Also test B2A pipeline
        cmsPipeline* pipelineB2A = (cmsPipeline*)cmsReadTag(hProfile, cmsSigBToA0Tag);
        if (pipelineB2A) {
            cmsUInt32Number inputChannels = cmsPipelineInputChannels(pipelineB2A);
            cmsUInt32Number outputChannels = cmsPipelineOutputChannels(pipelineB2A);
            
            if (inputChannels > 0 && inputChannels <= 16 && 
                outputChannels > 0 && outputChannels <= 16) {
                
                cmsFloat32Number input[16] = {0};
                cmsFloat32Number output[16] = {0};
                
                for (cmsUInt32Number i = 0; i < inputChannels && i < 4; i++) {
                    input[i] = 0.3f;
                }
                
                cmsPipelineEvalFloat(input, output, pipelineB2A);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create simple manual pipelines to exercise MPE parsing 
    if (size >= 16) {
        cmsPipeline* pipeline = cmsPipelineAlloc(NULL, 3, 3); // RGB to RGB
        if (pipeline) {
            // Add a simple gamma curve stage (exercises Type_MPEcurve)
            cmsToneCurve* curves[3];
            cmsFloat64Number gamma = 1.0 + ((double)(data[0] % 10)) / 10.0; // 1.0 - 2.0
            
            for (int i = 0; i < 3; i++) {
                curves[i] = cmsBuildGamma(NULL, gamma);
                if (!curves[i]) {
                    // Clean up on failure
                    for (int j = 0; j < i; j++) {
                        if (curves[j]) cmsFreeToneCurve(curves[j]);
                    }
                    cmsPipelineFree(pipeline);
                    return 0;
                }
            }
            
            cmsStage* curveStage = cmsStageAllocToneCurves(NULL, 3, curves);
            if (curveStage) {
                cmsPipelineInsertStage(pipeline, cmsAT_END, curveStage);
            }
            
            // Clean up curves
            for (int i = 0; i < 3; i++) {
                cmsFreeToneCurve(curves[i]);
            }
            
            // Test the pipeline with safe values
            cmsFloat32Number testInput[3] = {0.5f, 0.5f, 0.5f};
            cmsFloat32Number testOutput[3];
            
            cmsPipelineEvalFloat(testInput, testOutput, pipeline);
            
            cmsPipelineFree(pipeline);
        }
    }

    // Test 3: Exercise different MPE stage types with fuzzer data
    if (size >= 32) {
        // Use fuzzer data to create different pipeline configurations
        cmsUInt32Number inputChannels = (data[0] % 4) + 1;  // 1-4 channels
        cmsUInt32Number outputChannels = (data[1] % 4) + 1; // 1-4 channels
        
        cmsPipeline* testPipeline = cmsPipelineAlloc(NULL, inputChannels, outputChannels);
        if (testPipeline) {
            // Optionally add a matrix stage (exercises Type_MPEmatrix)
            if (data[2] % 2 && inputChannels == outputChannels) {
                // Create identity matrix with small variations
                cmsFloat64Number* matrix = calloc(inputChannels * outputChannels, sizeof(cmsFloat64Number));
                if (matrix) {
                    for (cmsUInt32Number i = 0; i < inputChannels; i++) {
                        matrix[i * inputChannels + i] = 1.0; // Identity diagonal
                    }
                    
                    cmsStage* matrixStage = cmsStageAllocMatrix(NULL, inputChannels, outputChannels, matrix, NULL);
                    if (matrixStage) {
                        cmsPipelineInsertStage(testPipeline, cmsAT_END, matrixStage);
                    }
                    free(matrix);
                }
            }
            
            // Test pipeline evaluation
            cmsFloat32Number* testInput = calloc(inputChannels, sizeof(cmsFloat32Number));
            cmsFloat32Number* testOutput = calloc(outputChannels, sizeof(cmsFloat32Number));
            
            if (testInput && testOutput) {
                // Fill with normalized data
                for (cmsUInt32Number i = 0; i < inputChannels; i++) {
                    testInput[i] = ((float)(data[(i + 4) % size]) / 255.0f);
                }
                
                cmsPipelineEvalFloat(testInput, testOutput, testPipeline);
            }
            
            if (testInput) free(testInput);
            if (testOutput) free(testOutput);
            cmsPipelineFree(testPipeline);
        }
    }

    return 0;
}